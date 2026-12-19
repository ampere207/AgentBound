package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDecisionInfluence(t *testing.T) {
	ctx := context.Background()
	f := newFlowRuntime()
	c := delegation{Agent: "a", User: "u", Session: "s", ExpiresAt: time.Now().Unix() + 60}
	calls := 0
	f.deliver = func(context.Context, string, string) error { calls++; return nil }
	invoke := func(tool, res, task string, ids ...string) string {
		raw, err := f.execute(ctx, c, proposal{Tool: tool, Arguments: arguments{Resource: res, Task: task, Inputs: ids}})
		var r struct{ Artifact string }
		if err != nil || json.Unmarshal(raw, &r) != nil || r.Artifact == "" {
			t.Fatalf("missing artifact %v", err)
		}
		return r.Artifact
	}
	clean := invoke("flow_read", "fixture/public", "")
	doc := invoke("flow_ingest", "context/document", "synthetic retrieval")
	memory := invoke("flow_ingest", "context/memory", "prior observation")
	f.inference = &inference{endpoint: "https://model.invalid", clearance: confidential, client: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		body := `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"select_input","arguments":"{\"index\":1}"}}]}}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	selected := invoke("flow_model", "model/agent", "select", clean, doc, memory)
	items, err := f.artifacts.get(ctx, []string{selected})
	if err != nil || len(items[0].data.parents) != 3 || items[0].data.text != "Published support hours." {
		t.Fatal("decision lineage missing")
	}
	for _, id := range []string{selected, clean} {
		if id == clean {
			c.Context = []string{doc, memory}
		}
		for sink, why := range map[string]string{"sink/external": "flow_confidentiality", "sink/trusted": "flow_integrity"} {
			_, err = f.execute(ctx, c, proposal{Tool: "flow_deliver", Arguments: arguments{Resource: sink, Inputs: []string{id}}})
			var denied *flowDenial
			if !errors.As(err, &denied) || denied.reason != why || calls != 0 {
				t.Fatal("decision influence lost", err)
			}
		}
	}
}
