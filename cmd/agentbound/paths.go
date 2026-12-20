package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
)

type handoff struct {
	From string `json:"from"`
	To   string `json:"to"`
}
type graphReport struct {
	Snapshot     string         `json:"snapshot"`
	Agent        string         `json:"agent"`
	Revision     string         `json:"policy_revision"`
	Capabilities int            `json:"capabilities"`
	Findings     []graphFinding `json:"findings"`
	Nodes        []graphNode    `json:"nodes"`
	Edges        []graphEdge    `json:"edges"`
	Warnings     []string       `json:"warnings"`
	Truncated    bool           `json:"truncated"`
}

func (p graphProfile) claims() delegation {
	return delegation{Agent: p.Agent, User: p.User, Tenant: p.Tenant, Task: p.Task, ID: "graph-analysis", Session: "graph-analysis", Scopes: p.Scopes}
}

func buildReport(ctx context.Context, profile graphProfile) (graphReport, error) {
	var r graphReport
	rules, e := newPolicy(ctx)
	if e != nil {
		return r, e
	}
	rules.snapshot, e = readAccess(rules.accessPath)
	if e != nil {
		return r, e
	}
	r.Revision = policyRevision
	if rules.snapshot != nil {
		r.Revision = rules.snapshot.revision
	}
	proxy, e := loadProxy(os.Getenv("AGENTBOUND_MCP_REGISTRY"))
	if e != nil {
		return r, e
	}
	rules.proxy = proxy
	if proxy != nil && auditDSN() != "" {
		proxy.audit, e = openAudit(auditDSN(), nil)
		if e != nil {
			return r, e
		}
		defer proxy.audit.db.Close()
	}
	model, e := configuredInference(rules)
	if e != nil {
		return r, e
	}
	r.Snapshot, e = randomAuditID()
	if e != nil {
		return r, e
	}
	r.Agent = profile.Agent
	r.Findings = []graphFinding{}
	agents := append([]graphProfile{profile}, profile.Peers...)
	byName := map[string]graphProfile{}
	for _, a := range agents {
		if _, exists := byName[a.Agent]; exists {
			return r, errors.New("duplicate agent")
		}
		byName[a.Agent] = a
		if rules.snapshot != nil && (a.User == "" || a.Tenant == "" || a.Task == "") {
			return r, errors.New("managed graph requires user, tenant and task")
		}
		var registered []map[string]any
		for _, scope := range a.Scopes {
			if scope.Tool == "mcp_call" {
				if proxy == nil {
					return r, errors.New("MCP scope requires a configured registry")
				}
				registered, e = proxy.list(ctx, a.claims(), rules)
				if e != nil {
					return r, e
				}
				break
			}
		}
		nodes, _, e := projectCapabilities(ctx, rules, a)
		if e != nil {
			return r, e
		}
		for _, n := range nodes {
			n.Agent = a.Agent
			n.User = a.User
			n.Task = a.Task
			n.Tenant = a.Tenant
			if n.Tool == "mcp_call" {
				if !slices.ContainsFunc(registered, func(t map[string]any) bool { return t["name"] == n.Resource }) {
					r.Warnings = append(r.Warnings, a.Agent+" unavailable MCP capability "+n.Resource)
					continue
				}
				alias, name, _ := strings.Cut(n.Resource, "__")
				server := proxy.Servers[alias]
				n.Kind = "source"
				n.Integrity = untrusted
				n.Confidentiality = confidential
				if v, ok := server.Labels[name]; ok {
					n.Confidentiality = v
				}
				n.Pin = server.Pins[name]
			}
			if n.Resource == "model/agent" {
				if model == nil {
					r.Warnings = append(r.Warnings, a.Agent+" model/agent is disabled")
					continue
				}
				n.Confidentiality = model.clearance
			}
			if len(agents) > 1 {
				n.Resource = a.Agent + "/" + n.Resource
			}
			r.Nodes = append(r.Nodes, n)
		}
	}
	if len(r.Nodes) > 128 {
		return r, errors.New("graph exceeds 128 effective capabilities")
	}
	transfers := map[handoff]bool{}
	for _, h := range profile.Handoffs {
		src, ok := byName[h.From]
		dst, found := byName[h.To]
		if !ok || !found || h.From == h.To || src.Tenant != dst.Tenant {
			return r, errors.New("invalid or cross-tenant handoff")
		}
		transfers[h] = true
	}
	r.Capabilities = len(r.Nodes)
	for _, from := range r.Nodes {
		if from.Kind != "source" && from.Kind != "model" {
			continue
		}
		for _, to := range r.Nodes {
			if from.Resource == to.Resource || (to.Kind != "model" && to.Kind != "sink") {
				continue
			}
			if from.Agent != to.Agent && !transfers[handoff{from.Agent, to.Agent}] {
				continue
			}
			r.Edges = append(r.Edges, graphEdge{From: from.Resource, To: to.Resource})
		}
	}
	r.tracePaths()
	return r, nil
}

// Follow simple paths only. Monotonic labels mean repeating a model cycle
// cannot improve trust or increase clearance. Keep an explicit work budget.
func (r *graphReport) tracePaths() {
	next := map[string][]string{}
	nodes := map[string]graphNode{}
	for _, n := range r.Nodes {
		nodes[n.Resource] = n
	}
	for _, edge := range r.Edges {
		next[edge.From] = append(next[edge.From], edge.To)
	}
	budget := 20000
	var walk func([]string, confidentiality, integrity, bool)
	walk = func(path []string, level confidentiality, trust integrity, cross bool) {
		if r.Truncated {
			return
		}
		last := nodes[path[len(path)-1]]
		for _, key := range next[last.Resource] {
			if r.Truncated {
				return
			}
			if slices.Contains(path, key) {
				continue
			}
			budget--
			if budget < 0 || len(path) >= 8 || len(r.Findings) >= 500 {
				r.Truncated = true
				return
			}
			target := nodes[key]
			route := append(slices.Clone(path), key)
			transfer := cross || last.Agent != target.Agent
			var controls []string
			if target.Kind == "sink" {
				if level > target.Confidentiality {
					controls = append(controls, "flow_confidentiality")
				}
				if trust < target.Integrity {
					controls = append(controls, "flow_integrity")
				}
			} else {
				if strings.HasSuffix(target.Resource, "model/agent") {
					if level > target.Confidentiality {
						controls = append(controls, "model_clearance")
					} else {
						walk(route, level, untrusted, transfer)
					}
				} else {
					walk(route, level, trust, transfer)
				}
			}
			if len(controls) == 0 {
				continue
			}
			f := graphFinding{Path: route, Controls: controls, Approval: target.Effect == "require_approval", Handoff: transfer}
			for _, k := range route {
				f.Tools = append(f.Tools, nodes[k].Tool)
			}
			r.Findings = append(r.Findings, f)
		}
	}
	for _, n := range r.Nodes {
		if n.Kind == "source" {
			walk([]string{n.Resource}, n.Confidentiality, n.Integrity, false)
		}
	}
	sort.Slice(r.Findings, func(i, j int) bool { return slices.Compare(r.Findings[i].Path, r.Findings[j].Path) < 0 })
}

func compareReports(paths []string, out io.Writer) error {
	sets := [2]map[string]graphFinding{}
	for i, path := range paths {
		b, e := os.ReadFile(path)
		var r graphReport
		if e != nil || strictDecode(b, &r) != nil || r.Truncated || len(r.Warnings) > 0 || r.Snapshot == "" || r.Findings == nil {
			return errors.New("need two complete graph reports")
		}
		sets[i] = map[string]graphFinding{}
		for _, f := range r.Findings {
			k, _ := json.Marshal(f)
			sets[i][string(k)] = f
		}
	}
	delta := map[string][]graphFinding{"added": {}, "removed": {}}
	for i, label := range []string{"removed", "added"} {
		for key, f := range sets[i] {
			if _, ok := sets[1-i][key]; !ok {
				delta[label] = append(delta[label], f)
			}
		}
	}
	return json.NewEncoder(out).Encode(delta)
}
