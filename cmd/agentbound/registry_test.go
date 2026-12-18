package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestToolRegistration(t *testing.T) {
	ctx := context.Background()
	registry, err := newToolRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	definition := fixtureTool
	totalCalls := 0
	call := func(_ int, method string, _ any) (json.RawMessage, error) {
		switch method {
		case "tools/list":
			return json.RawMessage(`{"tools":[` + definition + `]}`), nil
		case "tools/call":
			totalCalls++
			return json.RawMessage(`{}`), nil
		default:
			t.Fatalf("unexpected method %s", method)
			return nil, nil
		}
	}
	for _, tc := range []struct {
		name, definition, resource string
		want                       error
		calls                      int
	}{
		{"approved", fixtureTool, "public/welcome", nil, 1},
		{"schema rejection", fixtureTool, "private/welcome", errToolArguments, 1},
		{"definition drift", strings.Replace(fixtureTool, "synthetic", "changed", 1), "public/welcome", errToolQuarantined, 1},
		{"sticky quarantine", fixtureTool, "public/welcome", errToolQuarantined, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			definition = tc.definition
			p := proposal{Tool: "fixture_read", Arguments: arguments{Resource: tc.resource}}
			_, err := callRegisteredTool(ctx, registry, call, p)
			if !errors.Is(err, tc.want) || totalCalls != tc.calls {
				t.Fatalf("error=%v tool calls=%d", err, totalCalls)
			}
		})
	}
}
