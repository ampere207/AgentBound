package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRedisArtifactSharing(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_ARTIFACT_REDIS_URL")
	if dsn == "" {
		t.Skip("requires a disposable Redis database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{11}, 32)
	open := func() *redisArtifacts {
		t.Helper()
		store, err := newRedisArtifacts(dsn, key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.client.Close() })
		return store
	}
	issuer, consumer := newFlowRuntime(), newFlowRuntime()
	first, second := open(), open()
	issuer.artifacts, consumer.artifacts = first, second
	claims := delegation{Issuer: "issuer", Agent: "agent", User: "user", Session: "session", ExpiresAt: time.Now().Add(time.Minute).Unix()}
	result, err := issuer.execute(ctx, claims, proposal{Tool: "flow_read", Arguments: arguments{Resource: "fixture/customer"}})
	var ref struct {
		ID string `json:"artifact"`
	}
	if err != nil || json.Unmarshal(result, &ref) != nil || ref.ID == "" {
		t.Fatalf("store artifact: %v", err)
	}
	ciphertext, err := first.client.Get(ctx, artifactPrefix+ref.ID).Result()
	if err != nil || strings.Contains(ciphertext, "Synthetic customer record") {
		t.Fatal("Redis did not store encrypted artifact contents")
	}
	ttl, err := first.client.PTTL(ctx, artifactPrefix+ref.ID).Result()
	if err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatalf("incorrect artifact TTL %s: %v", ttl, err)
	}
	args := arguments{Resource: "sink/internal", Inputs: []string{ref.ID}}
	data, err := consumer.prepareDelivery(ctx, claims, args)
	if err != nil || data.secrecy != confidential || !strings.Contains(data.text, "Synthetic customer record") {
		t.Fatalf("second gateway could not recover artifact: %v", err)
	}
	other := claims
	other.Session = "other"
	if _, err := consumer.prepareDelivery(ctx, other, args); !errors.Is(err, errProvenance) {
		t.Fatalf("cross-session request: %v", err)
	}
	if err := first.client.Set(ctx, artifactPrefix+ref.ID, "tampered", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.prepareDelivery(ctx, claims, args); !errors.Is(err, errArtifactStore) {
		t.Fatalf("tampered artifact was not denied: %v", err)
	}
	expired := storedFlowData{owner: ownerOf(claims), data: flowData{expires: time.Now().Add(-time.Minute)}}
	if err := first.put(ctx, strings.Repeat("0", 32), expired); !errors.Is(err, errProvenance) {
		t.Fatalf("expired artifact was not denied: %v", err)
	}
}

func TestCacheCannotRestoreApproval(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_ARTIFACT_REDIS_URL")
	if dsn == "" {
		t.Skip("redis")
	}
	a := securityStore(t)
	cache, e := newRedisArtifacts(dsn, bytes.Repeat([]byte{3}, 32))
	if e != nil {
		t.Fatal(e)
	}
	defer cache.client.Close()
	s := approvalStore{a.db}
	ctx := context.Background()
	digest, _ := randomAuditID()
	id, err := s.create(ctx, digest, []byte("{}"), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ok, e := s.transition(ctx, id, digest, "pending", "approved"); !ok || e != nil {
		t.Fatal(e)
	}
	if ok, e := s.dispatch(ctx, id, digest); !ok || e != nil {
		t.Fatal(e)
	}
	cache.hint(ctx, "approval", id, digest, time.Minute)
	var got string
	if !cache.lookup(ctx, "approval", id, &got) || got != digest {
		t.Fatal("missing hint")
	}
	for range 2 {
		if ok, e := s.dispatch(ctx, id, digest); ok || e != nil {
			t.Fatal("consumption restored", e)
		}
		cache.client.Del(ctx, "agentbound:v1:approval:"+digestOf(id))
	}
	cache.client.Close()
	if cache.ping(ctx) == nil || cache.lookup(ctx, "approval", id, &got) {
		t.Fatal("outage")
	}
}
