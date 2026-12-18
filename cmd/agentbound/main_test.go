package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "fixture" {
		if err := serveFixture(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestInvocation(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dispatches := 0
	h := invokeTool(func(ctx context.Context, p proposal) (json.RawMessage, error) {
		dispatches++
		return executeFixture(ctx, binary, p)
	})
	const allowed = `{"tool":"fixture_read","arguments":{"resource":"public/welcome"}}`
	for _, tc := range []struct {
		name, body    string
		status, calls int
	}{
		{"unknown tool", strings.Replace(allowed, "fixture_read", "other", 1), 403, 0},
		{"restricted resource", strings.Replace(allowed, "public/welcome", "private/welcome", 1), 403, 0},
		{"duplicate resource", `{"tool":"fixture_read","arguments":{"resource":"private/welcome","resource":"public/welcome"}}`, 400, 0},
		{"trailing input", allowed + " {}", 400, 0},
		{"allowed", allowed, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/invoke", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status || dispatches != tc.calls {
				t.Fatalf("status=%d dispatches=%d body=%s", w.Code, dispatches, w.Body)
			}
			if tc.status == 200 && !bytes.Contains(w.Body.Bytes(), []byte(`"invocations":1`)) {
				t.Fatalf("missing fixture result: %s", w.Body)
			}
		})
	}
}
