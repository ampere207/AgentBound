package main

import (
	"bytes"
	"context"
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
