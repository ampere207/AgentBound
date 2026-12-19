package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegisteredProxy(t *testing.T) {
	token := strings.Repeat("ab", 32)
	t.Setenv("TEST_MCP_SECRET", token)
	dir := t.TempDir()
	config := filepath.Join(dir, "registry.json")
	raw, _ := json.Marshal(mcpProxy{State: dir, Servers: map[string]*mcpServer{"docs": {URL: "http://127.0.0.1:1234/mcp", Name: "agentbound-fixture", TokenEnv: "TEST_MCP_SECRET", Pins: map[string]string{"fixture_read": defaultFixturePin}}}})
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	count := 0
	load := func() *mcpProxy {
		p, e := loadProxy(config)
		if e != nil {
			t.Fatal(e)
		}
		p.Servers["docs"].transport.client.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
			var msg message
			json.NewDecoder(req.Body).Decode(&msg)
			if msg.Method == "tools/call" {
				count++
			}
			b, _ := json.Marshal(msg)
			r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(b))
			r.Header = req.Header
			w := httptest.NewRecorder()
			httpFixture(token).ServeHTTP(w, r)
			return w.Result(), nil
		})
		return p
	}
	p := load()
	ctx := context.Background()
	rules, e := newPolicy(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := delegation{Session: "s", Scopes: []capability{{"mcp_call", "docs__fixture_read"}}}
	tools, e := p.list(ctx, c, rules)
	if e != nil || len(tools) != 1 {
		t.Fatalf("discovery %v %v", tools, e)
	}
	a := arguments{Resource: "docs__fixture_read", Params: map[string]any{"resource": "private"}}
	if _, e = p.call(ctx, a); e != errToolArguments || count != 0 {
		t.Fatal(e)
	}
	a.Params["resource"] = "public/welcome"
	if _, e = p.call(ctx, a); e != nil || count != 1 {
		t.Fatal(e)
	}
	p.Servers["docs"].Pins["fixture_read"] = strings.Repeat("0", 64)
	for _, proxy := range []*mcpProxy{p, load()} {
		if _, e = proxy.call(ctx, a); e != errToolQuarantined || count != 1 {
			t.Fatal("quarantine failed", e)
		}
	}
	p = load()
	if e = p.reapprove(ctx, a.Resource, defaultFixturePin); e != nil {
		t.Fatal(e)
	}
	if _, e = p.call(ctx, a); e != nil || count != 2 {
		t.Fatal(e)
	}
}
