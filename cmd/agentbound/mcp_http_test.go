package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPMCPUsesRegistry(t *testing.T) {
	token := strings.Repeat("ab", 32)
	transport, err := newHTTPMCP("http://127.0.0.1:8082/mcp", token)
	if err != nil {
		t.Fatal(err)
	}
	fixture := httpFixture(token)
	var methods []string
	transport.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		var req message
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		methods = append(methods, req.Method)
		body, _ := json.Marshal(req)
		in := httptest.NewRequest(r.Method, r.URL.String(), strings.NewReader(string(body)))
		in.Header = r.Header.Clone()
		out := httptest.NewRecorder()
		fixture.ServeHTTP(out, in)
		return out.Result(), nil
	})
	p := proposal{Tool: "fixture_read", Arguments: arguments{Resource: "public/welcome"}}
	registry, err := newToolRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	result, err := transport.execute(context.Background(), registry, p)
	if err != nil || string(result) != string(fixtureOutput(1)) ||
		!reflect.DeepEqual(methods, []string{"initialize", "notifications/initialized", "tools/list", "tools/call"}) {
		t.Fatalf("result=%s calls=%v error=%v", result, methods, err)
	}
	methods = nil
	drifted, err := newToolRegistry(strings.Repeat("0", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.execute(context.Background(), drifted, p); err != errToolQuarantined ||
		!reflect.DeepEqual(methods, []string{"initialize", "notifications/initialized", "tools/list"}) {
		t.Fatalf("unapproved definition was dispatched: %v err=%v", methods, err)
	}
	out := httptest.NewRecorder()
	fixture.ServeHTTP(out, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
	if out.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated fixture returned %d", out.Code)
	}
}
