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
	grant    *delegation
	User     string         `json:"user,omitempty"`
	Tenant   string         `json:"tenant,omitempty"`
	Task     string         `json:"task,omitempty"`
	Peers    []graphProfile `json:"peers,omitempty"`
	Handoffs []handoff      `json:"handoffs,omitempty"`
	Agent    string         `json:"agent"`
	Scopes   []capability   `json:"scopes"`
}

type graphNode struct {
	Grant       string `json:"grant"`
	Parent      string `json:"parent_grant"`
	Session     string `json:"session"`
	Owner       string `json:"owner"`
	Destination string `json:"destination"`

	Agent           string          `json:"agent"`
	User            string          `json:"user"`
	Tenant          string          `json:"tenant"`
	Task            string          `json:"task"`
	Pin             string          `json:"pin"`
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
	Status    string `json:"status"`
	Principal string `json:"principal"`
	Revision  string `json:"policy_revision"`

	Handoff  bool     `json:"handoff,omitempty"`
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
	if len(profile.Peers) > 15 {
		return profile, errors.New("too many peers")
	}
	for i, a := range append([]graphProfile{profile}, profile.Peers...) {
		if !profileName.MatchString(a.Agent) || len(a.Scopes) < 1 || len(a.Scopes) > 64 || (i > 0 && (len(a.Peers) > 0 || len(a.Handoffs) > 0)) {
			return profile, errors.New("invalid peer")
		}
		for _, scope := range a.Scopes {
			if len(scope.Tool) == 0 || len(scope.Tool) > 64 || len(scope.Resource) == 0 || len(scope.Resource) > 128 {
				return profile, errors.New("invalid graph scope")
			}
		}
	}
	return profile, nil
}

func projectCapabilities(ctx context.Context, rules policy, profile graphProfile) ([]graphNode, []graphEdge, error) {
	claims := profile.claims()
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
		case "flow_ingest":
			node.Kind, node.Confidentiality, node.Integrity = "source", confidential, untrusted
		case "flow_read":
			if c := rules.connectors[scope.Resource]; c != nil {
				node.Kind, node.Pin = "source", c.revision
				node.Confidentiality, node.Integrity = c.labels()
				break
			}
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
			if c := rules.connectors[scope.Resource]; c != nil {
				node.Kind, node.Confidentiality, node.Integrity, node.Pin = "sink", public, trusted, c.revision
				break
			}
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
CREATE (snapshot:AgentBoundSnapshot {id:$id, agent:$agent, policy_revision:$revision, truncated:$truncated})
FOREACH (item IN $nodes |
  MERGE (principal:AgentBoundPrincipal {snapshot:$id, agent:item.agent, tenant:item.tenant, user:item.user, task:item.task})
  MERGE (snapshot)-[:INCLUDES]->(principal)
  CREATE (snapshot)-[:HAS_CAPABILITY]->(cap:AgentBoundCapability {
    snapshot:$id, agent:item.agent, tenant:item.tenant, principal:item.user, task:item.task, pin:item.pin, tool:item.tool, resource:item.resource, kind:item.kind,
    effect:item.effect, confidentiality:item.confidentiality, integrity:item.integrity
  })
  SET cap.owner=item.owner, cap.destination=item.destination, cap.grant_id=item.grant, cap.session=item.session
  MERGE (u:AgentBoundUser {snapshot:$id,tenant:item.tenant,name:item.user})
  MERGE (u)-[:REPRESENTED_BY]->(principal)
  MERGE (task:AgentBoundTask {snapshot:$id,name:item.task,tenant:item.tenant})
  MERGE (principal)-[:ASSIGNED]->(task)
  FOREACH (_ IN CASE WHEN item.grant='' THEN [] ELSE [1] END |
    MERGE (g:AgentBoundGrant {snapshot:$id,id:item.grant})
    SET g.parent=item.parent_grant
    MERGE (principal)-[:HOLDS]->(g)
    CREATE (g)-[:PERMITS]->(cap))
  CREATE (principal)-[:MAY_INVOKE]->(cap)
)
FOREACH (item IN $nodes |
 FOREACH (_ IN CASE WHEN item.parent_grant='' THEN [] ELSE [1] END |
 MERGE (child:AgentBoundGrant {snapshot:$id,id:item.grant})
 MERGE (parent:AgentBoundGrant {snapshot:$id,id:item.parent_grant})
 MERGE (parent)-[:DELEGATES]->(child)))
FOREACH (finding IN $findings |
 CREATE (snapshot)-[:PROJECTS]->(:AgentBoundRoute {status:finding.status, path:finding.path, controls:finding.controls, requires_review:finding.approval_required}))
WITH snapshot
UNWIND $edges AS edge
MATCH (snapshot)-[:HAS_CAPABILITY]->(a:AgentBoundCapability {resource:edge.from}),
      (snapshot)-[:HAS_CAPABILITY]->(b:AgentBoundCapability {resource:edge.to})
CREATE (a)-[:MAY_FLOW_TO {proposed_handoff: $mode="proposed" AND a.agent <> b.agent, registered_handoff: $mode="registered" AND a.kind="transfer"}]->(b)
`

func runRiskGraph(args []string, out io.Writer) error {
	if len(args) == 3 && args[0] == "diff" {
		return compareReports(args[1:], out)
	}
	local := len(args) == 2 && args[0] == "--local"
	if local {
		args = args[1:]
	}
	if len(args) != 1 {
		return errors.New("usage: agentbound graph [--local] profile.json|--registered | graph diff before.json after.json")
	}
	var profile graphProfile
	if args[0] == "--registered" {
		profile.Agent = "registered"
	} else {
		file, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer file.Close()
		profile, err = readGraphProfile(file)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if local {
		return analyzeRiskGraph(ctx, graphClient{}, profile, out)
	}
	db, err := newGraphClient(os.Getenv("AGENTBOUND_NEO4J_URL"), os.Getenv("AGENTBOUND_NEO4J_PASSWORD"))
	if err != nil {
		return err
	}
	return analyzeRiskGraph(ctx, db, profile, out)
}

func analyzeRiskGraph(ctx context.Context, db graphClient, profile graphProfile, out io.Writer) error {
	report, err := buildReport(ctx, profile)
	if err != nil {
		return err
	}
	if db.endpoint != "" {
		if _, err = db.query(ctx, writeGraph, map[string]any{"id": report.Snapshot, "agent": report.Agent, "mode": report.Mode, "findings": report.Findings, "revision": report.Revision, "truncated": report.Truncated, "nodes": report.Nodes, "edges": report.Edges}); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(report)
}
