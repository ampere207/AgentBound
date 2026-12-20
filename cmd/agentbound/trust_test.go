package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSharedTrust(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("postgres")
	}
	ctx := context.Background()
	store, e := openAudit(dsn, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer store.db.Close()
	if e = store.init(ctx); e != nil {
		t.Fatal(e)
	}
	key, _ := randomAuditID()
	server := &mcpServer{URL: "https://test.invalid/mcp", Name: "docs", Pins: map[string]string{"fixture_read": defaultFixturePin}}
	original := json.RawMessage(fixtureTool)
	if e = store.observeDefinition(ctx, key, server, "fixture_read", original, ""); e != nil {
		t.Fatal(e)
	}
	drift := json.RawMessage(strings.Replace(fixtureTool, "welcome", "changed", 1))
	if e = store.observeDefinition(ctx, key, server, "fixture_read", drift, ""); e == nil {
		t.Fatal("drift")
	}
	second, _ := openAudit(dsn, nil)
	defer second.db.Close()
	if e = second.observeDefinition(ctx, key, server, "fixture_read", original, ""); e == nil {
		t.Fatal("replica forgot quarantine")
	}
	if e = second.observeDefinition(ctx, key, server, "fixture_read", original, "operator"); e != nil {
		t.Fatal(e)
	}
	if e = store.observeDefinition(ctx, key, server, "fixture_read", original, ""); e != nil {
		t.Fatal(e)
	}
}

func securityStore(t *testing.T) *auditStore {
	t.Helper()
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("postgres")
	}
	a, e := openAudit(dsn, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.db.Close() })
	ctx := context.Background()
	if e = a.init(ctx); e != nil {
		t.Fatal(e)
	}
	if e = (approvalStore{a.db}).init(ctx); e != nil {
		t.Fatal(e)
	}
	return a
}

func TestReviewedMCP(t *testing.T) {
	a := securityStore(t)
	ctx := context.Background()
	token := strings.Repeat("ab", 32)
	transport, e := newHTTPMCP("https://fixture.invalid/mcp", token)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	drift := false
	transport.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var m message
		json.Unmarshal(b, &m)
		if m.Method == "tools/call" {
			calls++
			if !bytes.Contains(b, []byte("agentbound/operation")) {
				t.Error("missing operation")
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		w := httptest.NewRecorder()
		httpFixture(token).ServeHTTP(w, r)
		if drift && m.Method == "tools/list" {
			w.Body = bytes.NewBuffer(bytes.ReplaceAll(w.Body.Bytes(), []byte("synthetic"), []byte("altered")))
		}
		return w.Result(), nil
	})
	id, _ := randomAuditID()
	alias := "docs" + id[:8]
	resource := alias + "__fixture_read"
	server := &mcpServer{Name: "agentbound-fixture", URL: transport.endpoint, transport: transport, Pins: map[string]string{"fixture_read": defaultFixturePin}, Writes: []string{"fixture_read"}}
	proxy := &mcpProxy{audit: a, State: t.TempDir(), Servers: map[string]*mcpServer{alias: server}}
	f := newFlowRuntime()
	f.proxy = proxy
	rules, e := newPolicy(ctx)
	if e != nil {
		t.Fatal(e)
	}
	rules.proxy = proxy
	rules.accessPath = proxy.State + "/policy"
	access, _ := os.ReadFile("../../examples/access.json")
	if e = os.WriteFile(rules.accessPath, bytes.ReplaceAll(access, []byte("docs__fixture_read"), []byte(resource)), 0600); e != nil {
		t.Fatal(e)
	}
	svc := &approvalService{store: approvalStore{a.db}, flows: f, reviewFile: proxy.State + "/review"}
	reviewer := strings.Repeat("cd", 32)
	h := sha256.Sum256([]byte(reviewer))
	data, _ := json.Marshal([]reviewAuthority{{Name: "operator", Tenant: "lab", Risk: "high", Resources: []string{resource}, TokenHash: hex.EncodeToString(h[:])}})
	if e = os.WriteFile(svc.reviewFile, data, 0600); e != nil {
		t.Fatal(e)
	}
	auth := verifier{issuer: "test-issuer", key: make([]byte, 32)}
	claims := delegation{Issuer: auth.issuer, Audience: audience, Agent: "review-agent", User: "analyst", Tenant: "lab", Task: "triage", Attested: true, ID: id, Session: id, ExpiresAt: time.Now().Unix() + 60, Scopes: []capability{{"mcp_call", resource}}}
	var requestID string
	handler := invokeTool(auth, rules, svc, a, "", nil)
	invoke := func(arg, approval string, want int) string {
		t.Helper()
		body, _ := json.Marshal(proposal{Tool: "mcp_call", Arguments: arguments{Resource: resource, Params: map[string]any{"resource": arg}}})
		r := httptest.NewRequest("POST", "/v1/invoke", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-AgentBound-Session", id)
		r.Header.Set("Authorization", "Bearer "+signDelegation(t, claims, auth.key))
		if approval != "" {
			r.Header.Set("X-AgentBound-Approval", approval)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		requestID = w.Header().Get("X-AgentBound-Request-ID")
		var d decision
		json.Unmarshal(w.Body.Bytes(), &d)
		if w.Code != want {
			t.Fatalf("expected %d got %d %s", want, w.Code, d.Reason)
		}
		return d.ApprovalID
	}
	approve := func(id string) {
		rec, e := svc.store.get(ctx, id)
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest("POST", "/", nil)
		r.SetPathValue("id", id)
		r.Header.Set("Authorization", "Bearer "+reviewer)
		r.Header.Set("If-Match", `"`+rec.Digest+`"`)
		r.Header.Set("X-Review-Reason", "verified")
		w := httptest.NewRecorder()
		svc.review(w, r)
		if w.Code != 204 {
			t.Fatal("review", w.Code)
		}
	}
	const arg = "public/welcome"
	invoke("private", "", 403)
	old := invoke(arg, "", 202)
	approve(old)
	drift = true
	invoke(arg, old, 403)
	drift = false
	proxy.audit = securityStore(t)
	invoke(arg, old, 403)
	t.Setenv("AGENTBOUND_TOOL_ADMIN_NAME", "admin")
	if e = proxy.reapprove(ctx, resource, defaultFixturePin); e != nil {
		t.Fatal(e)
	}
	changes, e := a.definitionHistory(ctx, resource)
	raw, _ := json.Marshal(changes)
	if e != nil || !bytes.Contains(raw, []byte("description")) {
		t.Fatal("definition comparison", e)
	}
	invoke(arg, old, 403)
	fresh := invoke(arg, "", 202)
	approve(fresh)
	if calls != 0 {
		t.Fatal("premature dispatch")
	}
	invoke(arg, fresh, 200)
	head, err := a.verify(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/case"
	if err = a.archive(ctx, path, head); err != nil {
		t.Fatal(err)
	}
	// Change both live inputs. Replay must use only the captured evidence.
	if err = os.WriteFile(rules.accessPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	server.Pins["fixture_read"] = strings.Repeat("0", 64)
	event, v, err := readArchive(path, head, requestID)
	if err != nil {
		t.Fatal(err)
	}
	if result := reconstruct(ctx, event, v); !result.Matches {
		t.Fatal(result)
	}
	if reconstruct(ctx, event, nil).Status != "unverifiable" {
		t.Fatal("missing evidence")
	}
	event.Decision = "deny"
	if reconstruct(ctx, event, v).Status != "diverged" {
		t.Fatal("mismatched outcome")
	}
	if rec, err := svc.store.get(ctx, fresh); err != nil || rec.State != "consumed" || calls != 1 {
		t.Fatal("replay changed state")
	}
	if err = os.WriteFile(rules.accessPath, bytes.ReplaceAll(access, []byte("docs__fixture_read"), []byte(resource)), 0600); err != nil {
		t.Fatal(err)
	}
	server.Pins["fixture_read"] = defaultFixturePin
	invoke(arg, fresh, 403)
	if calls != 1 {
		t.Fatal("duplicate call")
	}
}

func TestOperationRecovery(t *testing.T) {
	ctx := context.Background()
	a, b := securityStore(t), securityStore(t)
	key, _ := randomAuditID()
	if a.reserve(ctx, key, 1) != nil || b.reserve(ctx, key, 1) == nil {
		t.Fatal("quota")
	}
	one, two := approvalStore{a.db}, approvalStore{b.db}
	makeID := func() string {
		id, e := one.create(ctx, key, []byte("{}"), time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		if ok, e := one.transition(ctx, id, key, "pending", "approved"); e != nil || !ok {
			t.Fatal(e)
		}
		return id
	}
	id, other := makeID(), makeID()
	if ok, e := two.dispatch(ctx, id, key); e != nil || !ok {
		t.Fatal("before dispatch", e)
	}
	if _, e := a.db.ExecContext(ctx, "UPDATE agentbound_approvals SET dispatched_at=now()-interval '3 minutes' WHERE id=$1", id); e != nil {
		t.Fatal(e)
	}
	if ok, e := one.dispatch(ctx, other, key); ok || e != nil {
		t.Fatal("unresolved duplicate", e)
	}
	proofID := other
	client := &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/proof/"+id {
			t.Error("unexpected evidence request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"` + proofID + `","status":"confirmed","receipt":"` + strings.Repeat("a", 64) + `"}`))}, nil
	})}
	reconcile := func() error {
		return one.reconcile(ctx, id, "https://audit.invalid/proof", strings.Repeat("a", 64), client)
	}
	if reconcile() == nil {
		t.Fatal("wrong proof")
	}
	proofID = id
	if e := reconcile(); e != nil {
		t.Fatal(e)
	}
	if ok, e := two.dispatch(ctx, id, key); e != nil || ok {
		t.Fatal("replayed confirmed operation", e)
	}
	if ok, e := two.dispatch(ctx, other, key); e != nil || ok {
		t.Fatal("duplicate outstanding authorization", e)
	}
}

func TestIsolatedWorker(t *testing.T) {
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	secret := t.TempDir() + "/private"
	if e = os.WriteFile(secret, []byte("test"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("TEST_PRIVATE", "test")
	binary, _ := os.Executable()
	raw, _ := os.ReadFile(binary)
	sum := sha256.Sum256(raw)
	s := mcpServer{Command: []string{binary, "probe", secret, listener.Addr().String()}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, e = s.worker(ctx); e == nil {
		t.Fatal("unapproved executable")
	}
	s.Executable = hex.EncodeToString(sum[:])
	cmd, file, e := s.worker(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	out, e := cmd.Output()
	if e != nil || string(out) != "isolated" {
		t.Fatal("sandbox", e)
	}
}

func TestSDKRejectsUntrustedReplies(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		wantCalls      int
	}{
		{"protocol", protocolVersion, "2000-01-01", 0},
		{"capability", `"tools":{}`, `"other":{}`, 0},
		{"identity", "agentbound-fixture", "other", 0},
		{"stateful", "", "", 0},
		{"content", `"type":"text"`, `"type":"image"`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := strings.Repeat("fa", 32)
			transport, err := newHTTPMCP("https://fixture.invalid/mcp", token)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			transport.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
				b, _ := io.ReadAll(r.Body)
				var m message
				json.Unmarshal(b, &m)
				if m.Method == "tools/call" {
					calls++
				}
				r.Body = io.NopCloser(bytes.NewReader(b))
				w := httptest.NewRecorder()
				httpFixture(token).ServeHTTP(w, r)
				if tc.name == "stateful" {
					w.Result().Header.Set("MCP-Session-Id", "unexpected")
				} else {
					w.Body = bytes.NewBufferString(strings.ReplaceAll(w.Body.String(), tc.from, tc.to))
				}
				return w.Result(), nil
			})
			server := &mcpServer{Name: "agentbound-fixture", ReadOnly: true, URL: transport.endpoint, transport: transport, Pins: map[string]string{"fixture_read": defaultFixturePin}}
			proxy := &mcpProxy{State: t.TempDir(), Servers: map[string]*mcpServer{"docs": server}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result, err := proxy.call(ctx, arguments{Resource: "docs__fixture_read", Params: map[string]any{"resource": "public/welcome"}})
			if err == nil || result != nil || calls != tc.wantCalls {
				t.Fatalf("rejection failed, calls=%d error=%v", calls, err)
			}
		})
	}
}
