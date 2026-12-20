package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOAuthRolePolicy(t *testing.T) {
	raw, e := os.ReadFile("../../examples/access.json")
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "access.json")
	save := func(b []byte) {
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save(raw)
	t.Setenv("AGENTBOUND_ACCESS_POLICY", path)
	rules, e := newPolicy(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	c := delegation{Issuer: "issuer", Audience: audience, Tenant: "lab", Task: "triage", Agent: "review-agent", User: "analyst", ID: "grant1", Session: "session", ExpiresAt: time.Now().Unix() + 60, Scopes: []capability{{"mcp_call", "docs__fixture_read"}}}
	active := true
	i := &introspector{endpoint: "https://issuer.invalid/check", client: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
		if r.FormValue("token") != "opaque" {
			t.Fatal("missing token")
		}
		response, _ := json.Marshal(struct {
			delegation
			Active bool `json:"active"`
		}{c, active})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(response))}, nil
	})}}
	calls := 0
	handler := invokeTool(verifier{issuer: c.Issuer, key: make([]byte, 32), remote: i}, rules, nil, nil, "", func(context.Context, delegation, proposal) (json.RawMessage, error) {
		calls++
		return json.RawMessage("{}"), nil
	})
	check := func(value string, status int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/v1/invoke", strings.NewReader(`{"tool":"mcp_call","arguments":{"resource":"docs__fixture_read","params":{"resource":"`+value+`"}}}`))
		req.Header.Set("Authorization", "Bearer opaque")
		req.Header.Set("X-AgentBound-Session", "session")
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		before := calls
		handler.ServeHTTP(out, req)
		if status == 200 {
			before++
		}
		if out.Code != status || calls != before {
			t.Fatalf("expected %d got %d calls %d: %s", status, out.Code, calls, out.Body)
		}
	}
	check("public/welcome", 200)
	check("other", 403)
	c.Tenant = "foreign"
	check("public/welcome", 403)
	c.Tenant = "lab"
	active = false
	check("public/welcome", 401)
	active = true
	save(bytes.Replace(raw, []byte(`"revoked_tokens": []`), []byte(`"revoked_tokens": ["grant1"]`), 1))
	check("public/welcome", 403)
	c.NotBefore = time.Now().Unix() - 1
	var registered accessPolicy
	if json.Unmarshal(raw, &registered) != nil {
		t.Fatal("policy")
	}
	registered.Grants = map[string]delegation{c.ID: c}
	saveRegistered := func() { body, _ := json.Marshal(registered); save(body) }
	saveRegistered()
	v := verifier{issuer: c.Issuer, remote: i, key: make([]byte, 32), registration: path}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Authorization", "Bearer opaque")
	if _, e := v.authenticate(r, time.Now()); e != nil {
		t.Fatal("registered OAuth grant", e)
	}
	registered.Sessions = []string{c.Session}
	saveRegistered()
	if _, e := v.authenticate(r, time.Now()); e == nil {
		t.Fatal("terminated OAuth session")
	}
	save([]byte("{}"))
	check("public/welcome", 503)
}

func TestPolicyPublishAndRollback(t *testing.T) {
	original, err := os.ReadFile("../../examples/access.json")
	if err != nil {
		t.Fatal(err)
	}
	o := operations{rules: policy{accessPath: filepath.Join(t.TempDir(), "policy.json")}}
	first, err := o.publish(original)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(original, []byte(`"revoked_tokens": []`), []byte(`"revoked_tokens": ["grant1"]`), 1)
	second, err := o.publish(changed)
	if err != nil || first == second {
		t.Fatal("revision did not change")
	}
	if _, err = o.publish([]byte("{}")); err == nil {
		t.Fatal("invalid update accepted")
	}
	live, err := readAccess(o.rules.accessPath)
	if err != nil || live.revision != second || live.active(delegation{ID: "grant1", Tenant: "lab", Task: "triage"}) {
		t.Fatal("revocation lost")
	}
	restored, err := o.publish(original)
	if err != nil || restored != first {
		t.Fatal("rollback failed")
	}
}
