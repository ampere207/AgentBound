package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func syntheticConnectors(t *testing.T) (connectors, string) {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile("../../examples/connectors.json")
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.ReplaceAll(string(b), "/run/agentbound", dir))
	if os.WriteFile(dir+"/catalog", b, 0600) != nil {
		t.Fatal("catalog")
	}
	all, err := loadConnectors(dir + "/catalog")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if err = os.WriteFile(c.Credential, []byte("synthetic-version-one"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return all, dir
}

func TestEnterpriseBoundary(t *testing.T) {
	all, dir := syntheticConnectors(t)
	ctx := context.Background()
	f := newFlowRuntime()
	f.connectors = all
	d := delegation{Tenant: "lab", Task: "triage", User: "analyst", Session: "s", ExpiresAt: time.Now().Unix() + 90}
	rules, err := newPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rules.connectors = all
	for name, c := range all {
		calls := 0
		expected := "synthetic-version-one"
		c.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if !matchesBearer(r, expected) || r.URL.String() != c.URL {
				t.Fatal("unexpected token or target")
			}
			status, body := 200, "synthetic response"
			if c.write() {
				var raw []byte
				if r.Body != nil {
					raw, _ = io.ReadAll(r.Body)
				}
				if r.Header.Get("Idempotency-Key") == "" {
					t.Fatal("operation ID missing")
				}
				if c.Contract == "conditional-v1" && r.Header.Get("If-Match") != `"`+c.Revision+`"` {
					t.Fatal("missing version")
				}
				if c.Kind == "record_delete" || c.Kind == "cloud_change" {
					if c.Kind == "record_delete" && r.Method != "DELETE" || c.Kind == "cloud_change" && (r.Method != "PATCH" || !strings.Contains(string(raw), "production")) {
						t.Fatal("bad conditional mutation")
					}
					status = 204
				} else if c.Kind == "github_issue" {
					if r.Method != "POST" || !strings.Contains(string(raw), "synthetic") {
						t.Fatal("issue body")
					}
					status = 201
				} else if c.Kind == "github_merge" {
					if r.Method != "PUT" || !strings.Contains(string(raw), c.SHA) {
						t.Fatal("missing SHA")
					}
					body = `{"merged":true}`
				} else {
					if r.Method != "POST" || !strings.Contains(string(raw), c.Recipient) {
						t.Fatal("recipient")
					}
					status = 202
				}
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		p := proposal{Tool: "flow_read", Arguments: arguments{Resource: name}}
		if c.write() {
			p.Tool = "flow_deliver"
		}
		d.Scopes = nil
		policy, e := rules.evaluate(ctx, d, "s", p)
		if e != nil || policy.Decision != "deny" || calls != 0 {
			t.Fatal("scope")
		}
		d.Scopes = []capability{{Tool: p.Tool, Resource: name}}
		policy, e = rules.evaluate(ctx, d, "s", p)
		if e != nil {
			t.Fatal(e)
		}
		if c.write() {
			if policy.Decision != "require_approval" {
				t.Fatal("missing review")
			}
			if _, e = f.execute(ctx, d, p); e == nil || calls != 0 {
				t.Fatal("review bypass")
			}
			if _, e = c.request(ctx, strings.Repeat("a", 32), "synthetic"); e != nil || calls != 1 {
				t.Fatal("write adapter")
			}
			continue
		}
		if policy.Decision != "allow" {
			t.Fatal("read policy")
		}
		c.PerMinute = 2
		for range 2 {
			result, e := f.execute(ctx, d, p)
			if e != nil || strings.Contains(string(result), "synthetic") || !strings.Contains(string(result), "confidential") || !strings.Contains(string(result), "untrusted") {
				t.Fatal("read labels")
			}
			expected = "synthetic-version-two"
			if os.WriteFile(c.Credential, []byte(expected), 0600) != nil {
				t.Fatal("rotation")
			}
		}
		if _, e = f.execute(ctx, d, p); e == nil || calls != 2 {
			t.Fatal("rate limit")
		}
	}
	if os.Chmod(dir+"/docs", 0644) != nil || all.ready(ctx) == nil {
		t.Fatal("credential mode")
	}
}

func TestAmbiguousEnterpriseDelivery(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("needs PostgreSQL")
	}
	ctx := context.Background()
	a, e := openAudit(dsn, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer a.db.Close()
	f := newFlowRuntime()
	f.connectors, _ = syntheticConnectors(t)
	s := approvalService{store: approvalStore{a.db}, flows: f}
	if e = s.store.init(ctx); e != nil {
		t.Fatal(e)
	}
	principal := delegation{Tenant: "lab", Task: "triage", User: "analyst", Agent: "agent", Session: "s", ExpiresAt: time.Now().Unix() + 90}
	c := f.connectors["enterprise/notify"]
	calls := 0
	c.client.Transport = testTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("lost acknowledgement") })
	p := proposal{Tool: "flow_deliver", Arguments: arguments{Resource: "enterprise/notify"}}
	invoke := func(ids ...string) (int, decision) {
		return s.invoke(ctx, principal, p, ids, decision{Decision: "require_approval", PolicyRevision: policyRevision})
	}
	for _, source := range []string{"fixture/customer", "fixture/external-note", "fixture/public"} {
		result, e := f.execute(ctx, principal, proposal{Tool: "flow_read", Arguments: arguments{Resource: source}})
		var ref struct{ Artifact string }
		if e != nil || json.Unmarshal(result, &ref) != nil {
			t.Fatal("fixture")
		}
		p.Arguments.Inputs = []string{ref.Artifact}
		status, d := invoke()
		if source != "fixture/public" {
			if status != 403 || calls != 0 {
				t.Fatal("unsafe source")
			}
			continue
		}
		if status != 202 {
			t.Fatal(status)
		}
		id := d.ApprovalID
		record, e := s.store.get(ctx, id)
		if e != nil {
			t.Fatal(e)
		}
		if ok, e := s.store.transition(ctx, id, record.Digest, "pending", "approved"); !ok || e != nil {
			t.Fatal("review")
		}
		c.Recipient = "changed@example.invalid"
		if code, _ := invoke(id); code != 403 || calls != 0 {
			t.Fatal("recipient substitution")
		}
		c.Recipient = "review@example.invalid"
		if code, _ := invoke(id); code != 502 || calls != 1 {
			t.Fatal("ack loss")
		}
		if code, _ := invoke(id); code != 403 || calls != 1 {
			t.Fatal("replay")
		}
	}
}

func TestConnectorRedirect(t *testing.T) {
	all, _ := syntheticConnectors(t)
	c := all["enterprise/document"]
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; http.Redirect(w, r, "/other", 302) }))
	defer srv.Close()
	c.URL = srv.URL + "/document"
	c.client.Transport = srv.Client().Transport
	if _, e := c.request(context.Background(), "", ""); e == nil || calls != 1 {
		t.Fatal("redirect followed")
	}
}

func TestReviewedDocumentDrift(t *testing.T) {
	all, _ := syntheticConnectors(t)
	c := all["enterprise/document"]
	text := "Synthetic release"
	sum := sha256.Sum256([]byte(text))
	c.PublicDigest = hex.EncodeToString(sum[:])
	c.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
	})
	f := newFlowRuntime()
	d := delegation{Tenant: "lab", Task: "triage", User: "analyst", Session: "synthetic", ExpiresAt: time.Now().Unix() + 60}
	read := func() (json.RawMessage, error) { return c.read(context.Background(), f, d, "enterprise/document") }
	raw, e := read()
	if e != nil || !strings.Contains(string(raw), `"integrity":"trusted"`) || !strings.Contains(string(raw), `"confidentiality":"public"`) {
		t.Fatal("approved content rejected")
	}
	text += " modified"
	if raw, e = read(); e == nil || raw != nil {
		t.Fatal("changed bytes acquired trusted status")
	}
}

func TestScopedLeaseAndConditionalWrite(t *testing.T) {
	all, _ := syntheticConnectors(t)
	c := all["enterprise/merge"]
	c.LeaseURL = "https://issuer.invalid/token"
	expires := time.Now().Unix() - 1
	calls, effects := 0, 0
	branch := "other"
	c.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == c.LeaseURL {
			var request map[string]string
			if json.NewDecoder(r.Body).Decode(&request) != nil || request["principal"] != "analyst" || request["operation"] != "github_merge" || request["revision"] != c.revision || request["destination"] != c.URL || !matchesBearer(r, "synthetic-version-one") {
				t.Error("lease scope")
			}
			b, _ := json.Marshal(map[string]any{"token": "leased-secret-test", "revision": c.revision, "expires": expires})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
		}
		calls++
		var body map[string]string
		if !matchesBearer(r, "leased-secret-test") || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("downstream credential")
		}
		status := 412
		if body["target_branch"] == branch && body["sha"] == c.SHA && r.Header.Get("If-Match") == `"`+c.Revision+`"` {
			effects++
			status = 200
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"merged":true}`))}, nil
	})
	run := func() error { id, _ := randomAuditID(); _, e := c.request(context.Background(), id, ""); return e }
	if run() == nil || calls != 0 {
		t.Fatal("expired lease")
	}
	expires = time.Now().Unix() + 60
	if !errors.Is(run(), errPrecondition) || effects != 0 || calls != 1 {
		t.Fatal("stale branch")
	}
	branch = "main"
	if e := run(); e != nil || effects != 1 {
		t.Fatal("valid merge", e)
	}
}
