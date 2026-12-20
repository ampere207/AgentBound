package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRiskProjectionHonorsPolicy(t *testing.T) {
	ctx := context.Background()
	rules, err := newPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nodes, edges, err := projectCapabilities(ctx, rules, graphProfile{
		Agent: "test", Scopes: []capability{
			{Tool: "flow_read", Resource: "fixture/customer"},
			{Tool: "flow_read", Resource: "fixture/customer"},
			{Tool: "flow_model", Resource: "model/local"},
			{Tool: "flow_deliver", Resource: "sink/reviewed"},
			{Tool: "flow_deliver", Resource: "sink/unknown"},
			{Tool: "fixture_read", Resource: "private/welcome"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 || len(edges) != 3 || nodes[0].Confidentiality != confidential ||
		nodes[2].Integrity != trusted || nodes[2].Effect != "require_approval" {
		t.Fatalf("unexpected graph: %+v %+v", nodes, edges)
	}
}

func TestNeo4jRiskGraph(t *testing.T) {
	address := os.Getenv("AGENTBOUND_TEST_NEO4J_URL")
	if address == "" {
		t.Skip("graph integration requires a disposable Neo4j database")
	}
	db, err := newGraphClient(address, os.Getenv("AGENTBOUND_NEO4J_PASSWORD"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open("../../examples/graph-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	profile, err := readGraphProfile(file)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := analyzeRiskGraph(ctx, db, profile, &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Snapshot string         `json:"snapshot"`
		Findings []graphFinding `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || !isHexSize(report.Snapshot, 16) {
		t.Fatalf("invalid report %s", out.String())
	}
	routes := map[string]string{
		"fixture/external-note,sink/external":             "permitted_egress",
		"fixture/external-note,model/local,sink/external": "permitted_egress",
		"fixture/customer,sink/external":                  "flow_confidentiality",
		"fixture/customer,model/local,sink/external":      "flow_confidentiality",
		"fixture/external-note,sink/reviewed":             "flow_integrity",
		"fixture/external-note,model/local,sink/reviewed": "flow_integrity",
	}
	for _, finding := range report.Findings {
		path := strings.Join(finding.Path, ",")
		reason, found := routes[path]
		approved := strings.HasSuffix(path, "sink/reviewed")
		if !found || !slices.Equal(finding.Controls, []string{reason}) || finding.Approval != approved {
			t.Fatalf("unexpected finding %+v", finding)
		}
		delete(routes, path)
	}
	if len(routes) != 0 || bytes.Contains(out.Bytes(), []byte("Synthetic customer record")) {
		t.Fatalf("missing paths or unexpected payload: %+v", routes)
	}
}

func TestTeamPaths(t *testing.T) {
	t.Setenv("AGENTBOUND_ACCESS_POLICY", "")
	t.Setenv("AGENTBOUND_MCP_REGISTRY", "")
	var b bytes.Buffer
	if e := runRiskGraph([]string{"--local", "../../examples/team-graph.json"}, &b); e != nil {
		t.Fatal(e)
	}
	var report graphReport
	if json.Unmarshal(b.Bytes(), &report) != nil || report.Truncated || len(report.Findings) != 8 {
		t.Fatalf("unexpected team report: %s", b.String())
	}
	multi := 0
	for _, f := range report.Findings {
		if !f.Handoff {
			t.Fatal("missing handoff")
		}
		if len(f.Path) == 4 {
			multi++
		}
	}
	if multi != 2 {
		t.Fatalf("expected two four-node paths, got %d", multi)
	}
	raw, _ := os.ReadFile("../../examples/team-graph.json")
	profile, e := readGraphProfile(bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	profile.Handoffs = nil
	r, e := buildReport(context.Background(), profile)
	if e != nil || len(r.Findings) != 0 {
		t.Fatal("inferred an undeclared transfer", e)
	}
	profile.Peers[0].Tenant = "other"
	profile.Handoffs = []handoff{{"retriever", "publisher"}}
	if _, e := buildReport(context.Background(), profile); e == nil {
		t.Fatal("cross tenant edge")
	}
}

func TestGraphDiscoversPinnedTools(t *testing.T) {
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	bin, _ := os.ReadFile(binary)
	hash := sha256.Sum256(bin)
	raw, e := json.Marshal(map[string]any{"state": dir, "servers": map[string]any{"docs": mcpServer{Name: "agentbound-fixture", ReadOnly: true, Executable: hex.EncodeToString(hash[:]), Command: []string{binary, "fixture"}, Pins: map[string]string{"fixture_read": defaultFixturePin}}}})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(dir+"/config.json", raw, 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("AGENTBOUND_MCP_REGISTRY", dir+"/config.json")
	t.Setenv("AGENTBOUND_ACCESS_POLICY", "../../examples/access.json")
	t.Setenv("AGENTBOUND_MODEL_URL", "https://model.invalid/chat")
	t.Setenv("AGENTBOUND_MODEL_TOKEN", "synthetic")
	t.Setenv("AGENTBOUND_MODEL_NAME", "model")
	a := graphProfile{Agent: "review-agent", User: "analyst", Tenant: "lab", Task: "triage", Scopes: []capability{{"mcp_call", "docs__fixture_read"}, {"flow_model", "model/agent"}, {"flow_deliver", "sink/external"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, e := buildReport(ctx, a)
	if e != nil || r.Capabilities != 2 || len(r.Findings) != 1 || r.Findings[0].Controls[0] != "model_clearance" {
		t.Fatalf("registry projection %v %+v", e, r)
	}
	paths := []string{dir + "/old", dir + "/new"}
	for _, path := range paths {
		b, _ := json.Marshal(r)
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		r.Findings = []graphFinding{}
	}
	var out bytes.Buffer
	if e = compareReports(paths, &out); e != nil || !strings.Contains(out.String(), `"removed":[{`) {
		t.Fatal("missing change", e)
	}
}
