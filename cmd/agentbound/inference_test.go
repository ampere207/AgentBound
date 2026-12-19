package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAgentInference(t *testing.T) {
	ctx := context.Background()
	rules, e := newPolicy(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := delegation{Issuer: "test", Agent: "agent", User: "user", Session: "s", ExpiresAt: time.Now().Unix() + 120, Scopes: []capability{{Tool: "flow_read", Resource: "fixture/public"}}}
	f := newFlowRuntime()
	calls := 0
	transport := testTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		out := `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"type":"function","id":"a","function":{"name":"flow_read","arguments":"{\"resource\":\"fixture/public\"}"}}]}}]}`
		if calls == 2 {
			data, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(data), "Published support hours.") {
				t.Fatal("missing tool result")
			}
			out = `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"done"}}]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(out))}, nil
	})
	f.inference = &inference{policy: rules, endpoint: "https://model.invalid/chat", client: &http.Client{Transport: transport}}
	raw, _ := f.execute(ctx, c, proposal{Tool: "flow_read", Arguments: arguments{Resource: "fixture/customer"}})
	var meta struct{ Artifact, Integrity string }
	json.Unmarshal(raw, &meta)
	action := proposal{Tool: "flow_model", Arguments: arguments{Resource: "model/agent", Task: "Summarize", Inputs: []string{meta.Artifact}}}
	if _, err := f.execute(ctx, c, action); err == nil || calls != 0 {
		t.Fatal("confidential transfer")
	}
	action.Arguments.Inputs = nil
	result, err := f.execute(ctx, c, action)
	if err != nil || calls != 2 || json.Unmarshal(result, &meta) != nil || meta.Integrity != "untrusted" || strings.Contains(string(result), "done") {
		t.Fatalf("agent loop: %v calls=%d", err, calls)
	}
	calls = 0
	c.Scopes = nil
	if _, err := f.execute(ctx, c, action); err == nil || calls != 1 {
		t.Fatal("unscoped result reached provider")
	}
}
