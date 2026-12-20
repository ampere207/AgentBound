package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestAuditLedger(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("audit test needs a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{17}, 32)
	admin, err := openAudit(dsn, key)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.db.Close()
	suffix, err := randomAuditID()
	if err != nil {
		t.Fatal(err)
	}
	schema := "audit_test_" + suffix
	if _, err := admin.db.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := admin.db.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	store := &auditStore{db: stdlib.OpenDB(*config), key: key}
	defer store.db.Close()
	if err := store.init(ctx); err != nil {
		t.Fatal(err)
	}
	prior, err := store.verify(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := verifier{issuer: "test-issuer", key: key}
	claims := delegation{
		Issuer: auth.issuer, Audience: audience, Agent: "agent", User: "user", Session: "session",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		Scopes:    []capability{{Tool: "fixture_read", Resource: "public/welcome"}},
	}
	rules, err := newPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	token := signDelegation(t, claims, key)
	handler := invokeTool(auth, rules, nil, store, defaultFixturePin,
		func(context.Context, delegation, proposal) (json.RawMessage, error) {
			return json.RawMessage(`{"text":"sensitive-result"}`), nil
		})
	request := func(resource string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/invoke",
			strings.NewReader(`{"tool":"fixture_read","arguments":{"resource":"`+resource+`"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-AgentBound-Session", claims.Session)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	var allowed, denied *httptest.ResponseRecorder
	var wg sync.WaitGroup
	wg.Go(func() { allowed = request("public/welcome") })
	wg.Go(func() { denied = request("sensitive-argument") })
	wg.Wait()
	if allowed.Code != http.StatusOK || denied.Code != http.StatusForbidden {
		t.Fatalf("allow=%d deny=%d", allowed.Code, denied.Code)
	}
	observer := strings.Repeat("af", 32)
	t.Setenv("AGENTBOUND_OBSERVER_TOKEN", observer)
	mux := http.NewServeMux()
	if err := registerOps(mux, store, nil, nil, rules); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, secret string
		status               int
		expected             string
	}{
		{"GET", "snapshot", token, 401, ""},
		{"GET", "snapshot?period=7d", observer, 200, `"calls":2`},
		{"POST", "publish", observer, 403, ""},
		{"POST", "replay", observer, 200, `"matches":true`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, "/v1/ops/"+tc.path, strings.NewReader(allowed.Header().Get("X-AgentBound-Request-ID")))
		req.Header.Set("Authorization", "Bearer "+tc.secret)
		mux.ServeHTTP(w, req)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.expected) {
			t.Errorf("%s status %d, expected %s", tc.path, w.Code, tc.expected)
		}
	}
	for _, tc := range []struct {
		response *httptest.ResponseRecorder
		expected []string
	}{
		{allowed, []string{"attempt", "outcome"}},
		{denied, []string{"outcome"}},
	} {
		var trace bytes.Buffer
		if err := store.trace(ctx, tc.response.Header().Get("X-AgentBound-Request-ID"), &trace); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(trace.String(), "sensitive-") || strings.Contains(trace.String(), token) {
			t.Fatal("trace exposed raw input, result, or credentials")
		}
		decoder := json.NewDecoder(&trace)
		for _, stage := range tc.expected {
			var event auditEvent
			if err := decoder.Decode(&event); err != nil || event.Stage != stage ||
				event.Agent != claims.Agent || event.RequestDigest == "" ||
				event.PolicyRevision != policyRevision || event.ToolRevision != defaultFixturePin {
				t.Fatalf("invalid audit event %+v err=%v", event, err)
			}
			if event.Stage == "outcome" && event.Status != tc.response.Code {
				t.Fatalf("outcome HTTP status %d", event.Status)
			}
		}
	}
	head, err := store.verify(ctx, &prior)
	if err != nil || head.Sequence != prior.Sequence+3 {
		t.Fatalf("head=%+v err=%v", head, err)
	}
	path := t.TempDir() + "/ledger"
	if e := store.archive(ctx, path, head); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(path)
	lines := bytes.Split(data, []byte("\n"))
	for _, bad := range [][]byte{data[:len(data)/2], bytes.Join(lines[1:], []byte("\n")), bytes.Replace(data, []byte("Hash"), []byte("Gone"), 1)} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readArchive(path, head, ""); err == nil {
			t.Fatal("accepted incomplete archive")
		}
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE agentbound_facts SET facts='{}'"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.verify(ctx, &head); err == nil {
		t.Fatal("accepted changed facts")
	}
	// Rewriting an entire valid suffix still fails against an external checkpoint.
	if _, err := store.db.ExecContext(ctx, `DELETE FROM agentbound_audit_events WHERE sequence=$1`, head.Sequence); err != nil {
		t.Fatal(err)
	}
	if _, err := store.verify(ctx, &head); err == nil {
		t.Fatal("checkpoint verification allowed a truncated history")
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE agentbound_audit_events SET event=convert_to('{}','UTF8') WHERE sequence=$1`, prior.Sequence+1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.verify(ctx, nil); err == nil {
		t.Fatal("chain verification allowed a modified event")
	}
}
