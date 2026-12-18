package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDerivedFlow(t *testing.T) {
	flows := newFlowRuntime()
	claims := delegation{
		Issuer: "issuer", Agent: "agent", User: "user", Session: "session",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	}
	deliveries := 0
	flows.deliver = func(_ context.Context, destination, text string) error {
		deliveries++
		if destination != "sink/internal" || !strings.Contains(text, "Synthetic customer record") {
			t.Fatalf("unexpected delivery to %s", destination)
		}
		return nil
	}
	invoke := func(as delegation, tool, resource string, ids ...string) (json.RawMessage, error) {
		return flows.execute(context.Background(), as, proposal{Tool: tool, Arguments: arguments{
			Resource: resource, Inputs: ids,
		}})
	}
	type artifactResult struct {
		ID              string   `json:"artifact"`
		Confidentiality string   `json:"confidentiality"`
		Integrity       string   `json:"integrity"`
		Provenance      []string `json:"provenance"`
	}
	artifact := func(tool, resource string, ids ...string) artifactResult {
		t.Helper()
		raw, err := invoke(claims, tool, resource, ids...)
		var result artifactResult
		if err != nil || json.Unmarshal(raw, &result) != nil || result.ID == "" {
			t.Fatalf("creating artifact: %v body=%s", err, raw)
		}
		if strings.Contains(string(raw), "Synthetic customer record") {
			t.Fatal("raw confidential value escaped in the response")
		}
		return result
	}
	customer := artifact("flow_read", "fixture/customer")
	note := artifact("flow_read", "fixture/external-note")
	summary := artifact("flow_model", "model/local", customer.ID, note.ID)
	derived := artifact("flow_model", "model/local", summary.ID)
	if derived.Confidentiality != "confidential" || derived.Integrity != "untrusted" ||
		!reflect.DeepEqual(derived.Provenance, []string{"fixture/customer", "fixture/external-note"}) {
		t.Fatalf("missing derived labels or provenance: %+v", derived)
	}
	for sink, reason := range map[string]string{"sink/external": "flow_confidentiality", "sink/trusted": "flow_integrity"} {
		_, err := invoke(claims, "flow_deliver", sink, derived.ID)
		var denied *flowDenial
		if !errors.As(err, &denied) || denied.reason != reason || deliveries != 0 {
			t.Fatalf("sink=%s error=%v deliveries=%d", sink, err, deliveries)
		}
	}
	other := claims
	other.Session = "other-session"
	if _, err := invoke(other, "flow_deliver", "sink/internal", derived.ID); !errors.Is(err, errProvenance) {
		t.Fatalf("cross-session handle error=%v", err)
	}
	if _, err := invoke(claims, "flow_deliver", "sink/internal", derived.ID); err != nil || deliveries != 1 {
		t.Fatalf("internal delivery error=%v deliveries=%d", err, deliveries)
	}
}
