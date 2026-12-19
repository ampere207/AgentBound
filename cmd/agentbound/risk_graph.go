package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"
)

type graphProfile struct {
	Agent  string       `json:"agent"`
	Scopes []capability `json:"scopes"`
}

type graphNode struct {
	Tool            string          `json:"tool"`
	Resource        string          `json:"resource"`
	Kind            string          `json:"kind"`
	Effect          string          `json:"effect"`
	Confidentiality confidentiality `json:"confidentiality"`
	Integrity       integrity       `json:"integrity"`
}

type graphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type graphFinding struct {
	Path     []string `json:"path"`
	Tools    []string `json:"tools"`
	Controls []string `json:"controls"`
	Approval bool     `json:"approval_required"`
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func readGraphProfile(in io.Reader) (graphProfile, error) {
	var profile graphProfile
	data, err := io.ReadAll(io.LimitReader(in, 16385))
	if err != nil || len(data) > 16384 {
		return profile, errors.New("graph profile exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return profile, errors.New("invalid graph profile")
	}
	if _, err := decoder.Token(); err != io.EOF || !profileName.MatchString(profile.Agent) ||
		len(profile.Scopes) == 0 || len(profile.Scopes) > 64 {
		return profile, errors.New("expected a profile name and 1 to 64 explicit scopes")
	}
	for _, scope := range profile.Scopes {
		if len(scope.Tool) == 0 || len(scope.Tool) > 64 || len(scope.Resource) == 0 || len(scope.Resource) > 128 {
			return profile, errors.New("invalid graph scope")
		}
	}
	return profile, nil
}

func projectCapabilities(ctx context.Context, rules policy, profile graphProfile) ([]graphNode, []graphEdge, error) {
	claims := delegation{Agent: profile.Agent, Session: "graph-analysis", Scopes: profile.Scopes}
	nodes, edges := []graphNode{}, []graphEdge{}
	seen := make(map[capability]bool)
	for _, scope := range profile.Scopes {
		if seen[scope] {
			continue
		}
		seen[scope] = true
		d, err := rules.evaluate(ctx, claims, claims.Session, proposal{
			Tool: scope.Tool, Arguments: arguments{Resource: scope.Resource},
		})
		if err != nil {
			return nil, nil, err
		}
		if d.Decision == "deny" {
			continue
		}
		node := graphNode{Tool: scope.Tool, Resource: scope.Resource, Effect: d.Decision, Kind: "tool"}
		switch scope.Tool {
		case "flow_read":
			data, ok := sourceData(scope.Resource)
			if !ok {
				return nil, nil, errors.New("policy source lacks classification")
			}
			node.Kind, node.Confidentiality, node.Integrity = "source", data.secrecy, data.integrity
		case "flow_model":
			if scope.Resource != "model/local" && scope.Resource != "model/agent" {
				return nil, nil, errors.New("policy model lacks flow metadata")
			}
			node.Kind = "model"
		case "flow_deliver":
			clearance, minimum, ok := sinkLimits(scope.Resource)
			if !ok {
				return nil, nil, errors.New("policy sink lacks flow limits")
			}
			node.Kind, node.Confidentiality, node.Integrity = "sink", clearance, minimum
		}
		nodes = append(nodes, node)
	}
	for _, from := range nodes {
		for _, to := range nodes {
			if (from.Kind == "source" && (to.Kind == "model" || to.Kind == "sink")) ||
				(from.Kind == "model" && to.Kind == "sink") {
				edges = append(edges, graphEdge{From: from.Resource, To: to.Resource})
			}
		}
	}
	return nodes, edges, nil
}

const writeGraph = `
CREATE (snapshot:AgentBoundSnapshot {id:$id, agent:$agent, policy_revision:$revision})
FOREACH (item IN $nodes |
  CREATE (snapshot)-[:HAS_CAPABILITY]->(:AgentBoundCapability {
    snapshot:$id, tool:item.tool, resource:item.resource, kind:item.kind,
    effect:item.effect, confidentiality:item.confidentiality, integrity:item.integrity
  })
)
WITH snapshot
UNWIND $edges AS edge
MATCH (snapshot)-[:HAS_CAPABILITY]->(a:AgentBoundCapability {resource:edge.from}),
      (snapshot)-[:HAS_CAPABILITY]->(b:AgentBoundCapability {resource:edge.to})
CREATE (a)-[:MAY_FLOW_TO]->(b)
`

const findGraphRisks = `
MATCH (snapshot:AgentBoundSnapshot {id:$id})-[:HAS_CAPABILITY]->(src:AgentBoundCapability {kind:'source'})
MATCH path = (src)-[:MAY_FLOW_TO*1..2]->(sink:AgentBoundCapability {kind:'sink', snapshot:$id})
WHERE src.confidentiality > sink.confidentiality OR src.integrity < sink.integrity
RETURN [n IN nodes(path) | n.resource] AS path,
       [n IN nodes(path) | n.tool] AS tools,
       (CASE WHEN src.confidentiality > sink.confidentiality THEN ['flow_confidentiality'] ELSE [] END +
        CASE WHEN src.integrity < sink.integrity THEN ['flow_integrity'] ELSE [] END) AS controls,
       sink.effect = 'require_approval' AS approval
ORDER BY path
`

func runRiskGraph(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: agentbound graph profile.json")
	}
	file, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer file.Close()
	profile, err := readGraphProfile(file)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := newGraphClient(os.Getenv("AGENTBOUND_NEO4J_URL"), os.Getenv("AGENTBOUND_NEO4J_PASSWORD"))
	if err != nil {
		return err
	}
	return analyzeRiskGraph(ctx, db, profile, out)
}

func analyzeRiskGraph(ctx context.Context, db graphClient, profile graphProfile, out io.Writer) error {
	rules, err := newPolicy(ctx)
	if err != nil {
		return err
	}
	nodes, edges, err := projectCapabilities(ctx, rules, profile)
	if err != nil {
		return err
	}
	id, err := randomAuditID()
	if err != nil {
		return err
	}
	if _, err := db.query(ctx, writeGraph, map[string]any{
		"id": id, "agent": profile.Agent, "revision": policyRevision, "nodes": nodes, "edges": edges,
	}); err != nil {
		return err
	}
	rows, err := db.query(ctx, findGraphRisks, map[string]any{"id": id})
	if err != nil {
		return err
	}
	findings := make([]graphFinding, 0, len(rows))
	for _, row := range rows {
		var finding graphFinding
		if len(row) != 4 || json.Unmarshal(row[0], &finding.Path) != nil ||
			json.Unmarshal(row[1], &finding.Tools) != nil || json.Unmarshal(row[2], &finding.Controls) != nil ||
			json.Unmarshal(row[3], &finding.Approval) != nil || len(finding.Path) < 2 ||
			len(finding.Tools) != len(finding.Path) || len(finding.Controls) == 0 {
			return errors.New("unexpected graph finding")
		}
		findings = append(findings, finding)
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(map[string]any{
		"snapshot": id, "agent": profile.Agent, "policy_revision": policyRevision,
		"capabilities": len(nodes), "findings": findings,
	})
}
