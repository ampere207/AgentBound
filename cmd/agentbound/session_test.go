package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestManagedInfluence(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("PostgreSQL")
	}
	ctx := context.Background()
	key := []byte(strings.Repeat("s", 32))
	audit, e := openAudit(dsn, key)
	if e != nil {
		t.Fatal(e)
	}
	defer audit.db.Close()
	if e = audit.init(ctx); e != nil {
		t.Fatal(e)
	}
	sid, _ := randomAuditID()
	c := delegation{Attested: true, Issuer: "test", Audience: audience, Agent: "a", User: "u", Tenant: "t", Task: "test", ID: "j", Session: sid, ExpiresAt: time.Now().Unix() + 300}
	for _, pair := range []capability{{"flow_transfer", "publish"}, {"flow_transfer", "share"}, {"flow_read", "fixture/public"}, {"flow_ingest", "context/document"}, {"flow_deliver", "sink/external"}, {"flow_deliver", "sink/internal"}, {"flow_deliver", "sink/trusted"}} {
		c.Scopes = append(c.Scopes, pair)
	}
	path := t.TempDir() + "/access"
	var perms []permission
	for _, s := range c.Scopes {
		perms = append(perms, permission{capability: s, Task: c.Task, Effect: "allow"})
	}
	sum := sha256.Sum256([]byte("Published support hours."))
	rule := transferRule{Tenant: "t", User: "u", Task: "test", Agent: "reader", Session: sid + "-recipient", Reason: "checked"}
	release := rule
	release.PublicSHA = hex.EncodeToString(sum[:])
	for _, name := range []string{"publish", "share"} {
		perms = append(perms, permission{capability: capability{"flow_receive", name}, Task: c.Task, Effect: "allow"})
	}
	b, _ := json.Marshal(accessPolicy{Transfers: map[string]transferRule{"share": rule, "publish": release}, Bindings: []binding{{Agent: "reader", User: "u", Tenant: "t", Roles: []string{"r"}}, {Agent: "a", User: "u", Tenant: "t", Roles: []string{"r"}}}, Roles: map[string][]permission{"r": perms}})
	if os.WriteFile(path, b, 0600) != nil {
		t.Fatal("policy")
	}
	t.Setenv("AGENTBOUND_ACCESS_POLICY", path)
	f := newFlowRuntime()
	f.accessPath = path
	calls := 0
	f.deliver = func(context.Context, string, string) error { calls++; return nil }
	invoke := func(tool string, args arguments, want int) decision {
		rules, err := newPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(proposal{Tool: tool, Arguments: args})
		r := httptest.NewRequest("POST", "/v1/invoke", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+signDelegation(t, c, key))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-AgentBound-Session", c.Session)
		w := httptest.NewRecorder()
		invokeTool(verifier{issuer: c.Issuer, key: key}, rules, nil, audit, "", f.execute)(w, r)
		var d decision
		if json.Unmarshal(w.Body.Bytes(), &d) != nil || w.Code != want {
			t.Fatalf("%s %d %s", tool, w.Code, d.Reason)
		}
		if tool == "flow_deliver" && (d.Reason == "flow_confidentiality" || d.Reason == "flow_integrity" || want == 200) {
			var raw, protected []byte
			var ev auditEvent
			var v evidence
			err = audit.db.QueryRowContext(ctx, "SELECT event,facts FROM agentbound_audit_events JOIN agentbound_facts USING(sequence) WHERE request_id=$1 ORDER BY sequence DESC LIMIT 1", w.Header().Get("X-AgentBound-Request-ID")).Scan(&raw, &protected)
			if err != nil || json.Unmarshal(raw, &ev) != nil || json.Unmarshal(protected, &v) != nil || !reconstruct(ctx, ev, &v).Matches {
				t.Fatal("historical flow decision", d.Reason, err)
			}
		}
		return d
	}
	clean := invoke("flow_read", arguments{Resource: "fixture/public"}, 200)
	var meta struct{ Artifact string }
	json.Unmarshal(clean.Result, &meta)
	invoke("flow_ingest", arguments{Resource: "context/document", Task: "synthetic influence"}, 200)
	send := func(dest string, want int) {
		invoke("flow_deliver", arguments{Resource: dest, Inputs: []string{meta.Artifact}}, want)
	}
	// Recreate the store connection as on gateway restart.
	audit, e = openAudit(dsn, key)
	if e != nil {
		t.Fatal(e)
	}
	defer audit.db.Close()
	send("sink/external", 403)
	send("sink/trusted", 403)
	if calls != 0 {
		t.Fatal("protected effect")
	}
	send("sink/internal", 200)
	if calls != 1 {
		t.Fatal("internal failed")
	}
	for _, name := range []string{"publish", "share"} {
		out := invoke("flow_transfer", arguments{Resource: name, Inputs: []string{meta.Artifact}}, 200)
		var received struct{ Artifact string }
		json.Unmarshal(out.Result, &received)
		target := c
		target.Agent = rule.Agent
		target.Session = rule.Session
		data, _, e := f.resolve(ctx, ownerOf(target), []string{received.Artifact})
		if e != nil || (name == "publish") != (data.integrity == trusted && data.secrecy == public) {
			t.Fatal("transfer classification", name, e)
		}
		if _, _, e = f.resolve(ctx, ownerOf(c), []string{received.Artifact}); e == nil {
			t.Fatal("owner bypass")
		}
	}
	send("sink/trusted", 403)
	c.Session += "2"
	send("sink/internal", 403)
	clean = invoke("flow_read", arguments{Resource: "fixture/public"}, 200)
	json.Unmarshal(clean.Result, &meta)
	c.Attested = false
	send("sink/external", 403)
	c.Attested = true
	send("sink/external", 200)
	if calls != 2 {
		t.Fatal("independent workflow")
	}
}
