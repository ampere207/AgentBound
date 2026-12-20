package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRegisteredRoutes(t *testing.T) {
	now := time.Now().Unix()
	c := delegation{Issuer: "issuer", Audience: audience, Agent: "reader", ID: "read", User: "alice", Session: "s", Tenant: "org", Task: "work", Attested: true, NotBefore: now - 1, ExpiresAt: now + 90, Scopes: []capability{{"flow_read", "fixture/customer"}, {"flow_read", "fixture/public"}, {"flow_transfer", "pass"}}}
	d := c
	d.Agent = "sender"
	d.Session = "other"
	d.ID = "send"
	d.Scopes = []capability{{"flow_deliver", "sink/external"}, {"flow_deliver", "sink/internal"}}
	a := accessPolicy{Bindings: []binding{{Agent: c.Agent, Tenant: c.Tenant, User: c.User, Roles: []string{"role"}}, {Agent: d.Agent, Tenant: c.Tenant, User: c.User, Roles: []string{"role"}}}, Roles: map[string][]permission{}, Grants: map[string]delegation{"read": c, "send": d}, Transfers: map[string]transferRule{"pass": {Agent: d.Agent, User: d.User, Task: d.Task, Session: d.Session, Tenant: d.Tenant, Reason: "share"}}}
	for _, s := range append(append(c.Scopes, d.Scopes...), capability{"flow_receive", "pass"}) {
		a.Roles["role"] = append(a.Roles["role"], permission{capability: s, Effect: "allow", Task: c.Task})
	}
	path := t.TempDir() + "/policy"
	t.Setenv("AGENTBOUND_ACCESS_POLICY", path)
	t.Setenv("AGENTBOUND_ISSUER", "issuer")
	run := func() graphReport {
		raw, _ := json.Marshal(a)
		os.WriteFile(path, raw, 0600)
		r, e := buildReport(context.Background(), graphProfile{Agent: "registered"})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	r := run()
	if len(r.Findings) != 2 {
		t.Fatalf("expected blocked and exposed paths, got %d", len(r.Findings))
	}
	if r.Findings[0].Status != "blocked" || r.Findings[1].Status != "exposed" {
		t.Fatal("route classification")
	}
	if url := os.Getenv("AGENTBOUND_TEST_NEO4J_URL"); url != "" {
		db, e := newGraphClient(url, os.Getenv("AGENTBOUND_NEO4J_PASSWORD"))
		if e != nil {
			t.Fatal(e)
		}
		if e = analyzeRiskGraph(context.Background(), db, graphProfile{Agent: "registered"}, io.Discard); e != nil {
			t.Fatal(e)
		}
		rows, e := db.query(context.Background(), "MATCH (:AgentBoundSnapshot {agent:'registered'})-[:PROJECTS]->(r:AgentBoundRoute) RETURN DISTINCT r.status", nil)
		if e != nil || len(rows) != 2 {
			t.Fatal("missing projected routes", e)
		}
	}
	// Removing the public write leaves the internal route available.
	original := d
	d.Scopes = d.Scopes[1:]
	a.Grants[d.ID] = d
	safe := run()
	if len(safe.Findings) != 0 || safe.Capabilities != 4 || safe.Revision == r.Revision {
		t.Fatal("permission change did not remove the public route")
	}
	a.Grants[d.ID] = original
	child := c
	child.ID = "expanded"
	child.Parent = c.ID
	child.Scopes = original.Scopes
	a.Grants[child.ID] = child
	if expanded := run(); len(expanded.Excluded) != 1 || !strings.Contains(expanded.Excluded[0], "excessive delegation") {
		t.Fatal("unreported excessive delegation")
	}
	child.Parent = child.ID
	a.Grants[child.ID] = child
	if len(run().Cycles) == 0 {
		t.Fatal("unreported grant cycle")
	}
	delete(a.Grants, child.ID)
	a.Sessions = []string{d.Session}
	if len(run().Findings) != 0 {
		t.Fatal("terminated recipient")
	}
}
