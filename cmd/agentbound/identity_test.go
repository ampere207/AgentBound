package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGrantChainAndReview(t *testing.T) {
	now := time.Now().Unix()
	root := delegation{Issuer: "issuer", Audience: audience, Agent: "agent", User: "owner", Tenant: "tenant", Task: "triage", ID: "parent", Session: "sid", NotBefore: now - 1, ExpiresAt: now + 120, Scopes: []capability{{"flow_read", "fixture/public"}}}
	root.Scopes = append(root.Scopes, capability{"flow_read", "fixture/customer"})
	child := root
	child.Scopes = child.Scopes[:1:1]
	child.ID = "leaf"
	child.Parent = root.ID
	a := accessPolicy{Bindings: []binding{{Agent: root.Agent, User: root.User, Tenant: root.Tenant, Roles: []string{"role"}}}, Roles: map[string][]permission{"role": {{capability: root.Scopes[0], Task: root.Task, Effect: "allow"}, {capability: root.Scopes[1], Task: root.Task, Effect: "allow"}, {capability: capability{"flow_deliver", "sink/external"}, Task: root.Task, Effect: "allow"}}}, Grants: map[string]delegation{root.ID: root, child.ID: child}}
	if !a.chain(child, time.Now()) {
		t.Fatal("valid child rejected")
	}
	a.Sessions = []string{root.Session}
	if a.chain(child, time.Now()) {
		t.Fatal("terminated session")
	}
	a.Sessions = nil
	a.Disabled = []string{root.Agent}
	if a.chain(child, time.Now()) {
		t.Fatal("disabled agent")
	}
	a.Disabled = nil
	a.Revoked = []string{"parent"}
	if a.chain(child, time.Now()) {
		t.Fatal("revoked parent")
	}
	a.Revoked = nil
	child.Scopes = append(child.Scopes, capability{"flow_deliver", "sink/external"})
	a.Grants[child.ID] = child
	if a.chain(child, time.Now()) {
		t.Fatal("expanded child")
	}
	child.Scopes = root.Scopes
	a.Grants[child.ID] = child
	path := t.TempDir() + "/ring"
	ring := keyRing{Active: "old", Keys: map[string]string{"old": strings.Repeat("ab", 32)}}
	save := func() {
		b, _ := json.Marshal(ring)
		if os.WriteFile(path, b, 0600) != nil {
			t.Fatal("ring")
		}
	}
	save()
	v := verifier{issuer: root.Issuer, key: make([]byte, 32), ring: path}
	token, e := ring.issue(child)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	ring.Keys["new"] = strings.Repeat("cd", 32)
	ring.Active = "new"
	save()
	if _, e = v.authenticate(r, time.Now()); e != nil {
		t.Fatal(e)
	}
	delete(ring.Keys, "old")
	save()
	if _, e = v.authenticate(r, time.Now()); e == nil {
		t.Fatal("retired key")
	}
	scope := reviewAuthority{Name: "owner", Tenant: "tenant", Risk: "high", Resources: []string{"sink/reviewed"}}
	b, _ := json.Marshal(approvalBinding{User: "owner", Tenant: "tenant", Risk: "high", Proposal: proposal{Arguments: arguments{Resource: "sink/reviewed"}}})
	if scope.permits(b) {
		t.Fatal("self approval")
	}
	scope.Name = "other"
	if !scope.permits(b) {
		t.Fatal("reviewer")
	}
	scope.Tenant = "foreign"
	if scope.permits(b) {
		t.Fatal("wrong tenant")
	}
}

func TestCanonicalTarget(t *testing.T) {
	all, _ := syntheticConnectors(t)
	mail := all["enterprise/notify"]
	u, _ := url.Parse(mail.URL)
	mail.Recipient = ""
	mail.Recipients = []string{"user@example.invalid", "other@elsewhere.invalid"}
	if mail.normalize(u) {
		t.Fatal("unauthorized domain")
	}
	mail.Recipients = []string{"user@example.invalid", "other@example.invalid"}
	if !mail.normalize(u) {
		t.Fatal("valid addresses")
	}
	merge := all["enterprise/merge"]
	u, _ = url.Parse(merge.URL)
	merge.Branch = ""
	if merge.normalize(u) {
		t.Fatal("missing branch")
	}
	if all["enterprise/records"].matches(delegation{User: "analyst", Tenant: "wrong", Task: "triage"}) {
		t.Fatal("foreign record")
	}
}
