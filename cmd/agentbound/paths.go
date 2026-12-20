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
	"time"
)

type handoff struct {
	From string `json:"from"`
	To   string `json:"to"`
}
type graphReport struct {
	Mode     string     `json:"mode"`
	Cycles   [][]string `json:"cycles"`
	Excluded []string   `json:"excluded"`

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
	if p.grant != nil {
		return *p.grant
	}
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
	r.Mode = "proposed"
	if profile.Agent == "registered" && profile.Scopes == nil {
		r.Mode = "registered"
		if rules.snapshot == nil || os.Getenv("AGENTBOUND_ISSUER") == "" {
			return r, errors.New("registered analysis needs access policy and issuer")
		}
		agents, profile.Handoffs = r.registered(rules.snapshot)
	}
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
					if r.Mode == "registered" {
						r.Warnings = append(r.Warnings, a.Agent+" missing registry")
						break
					}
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
			if a.grant != nil {
				n.Agent = a.grant.Agent
				n.Grant = a.grant.ID
				n.Parent = a.grant.Parent
				n.Session = a.grant.Session
				if !a.grant.Attested && (n.Effect == "require_approval" || n.Tool == "flow_transfer" || n.Kind == "sink" && n.Resource != "sink/internal") {
					r.Excluded = append(r.Excluded, a.Agent+" unattested "+n.Resource)
					continue
				}
			}
			n.Owner = a.User
			if c := rules.connectors[n.Resource]; c != nil {
				n.Owner = c.Owner
				n.Destination = c.URL
			}
			if n.Tool == "flow_transfer" {
				n.Kind = "transfer"
			}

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
				if server.isWrite(name) {
					n.Kind = "sink"
					n.Confidentiality = public
					n.Integrity = trusted
					n.Destination = server.Name
				}
			}
			if n.Resource == "model/agent" {
				if model == nil {
					r.Warnings = append(r.Warnings, a.Agent+" model/agent is disabled")
					continue
				}
				n.Confidentiality = model.clearance
			}
			if len(agents) > 1 || a.grant != nil {
				n.Resource = a.Agent + "/" + n.Resource
			}
			r.Nodes = append(r.Nodes, n)
		}
	}
	if len(r.Nodes) > 128 {
		r.Truncated = true
		r.Nodes = r.Nodes[:128]
	}
	transfers := map[handoff]bool{}
	for _, h := range profile.Handoffs {
		if r.Mode == "registered" {
			transfers[h] = true
			continue
		}
		src, ok := byName[h.From]
		dst, found := byName[h.To]
		if !ok || !found {
			r.Warnings = append(r.Warnings, "unresolved handoff "+h.From+" to "+h.To)
			continue
		}
		if h.From == h.To || src.Tenant != dst.Tenant {
			return r, errors.New("invalid or cross-tenant handoff")
		}
		transfers[h] = true
	}
	r.Capabilities = len(r.Nodes)
	for _, from := range r.Nodes {
		if from.Kind != "source" && from.Kind != "model" && from.Kind != "transfer" {
			continue
		}
		for _, to := range r.Nodes {
			if from.Resource == to.Resource || (to.Kind != "model" && to.Kind != "sink" && to.Kind != "transfer") {
				continue
			}
			if r.Mode == "registered" {
				if from.Kind == "transfer" {
					if !transfers[handoff{from.Resource, to.Grant}] {
						continue
					}
				} else if from.Grant != to.Grant {
					continue
				}
			} else if from.Agent != to.Agent && !transfers[handoff{from.Agent, to.Agent}] {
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
				if len(r.Cycles) < 100 {
					r.Cycles = append(r.Cycles, append(slices.Clone(path), key))
				} else {
					r.Truncated = true
				}
				continue
			}
			budget--
			if budget < 0 || len(path) >= 8 || len(r.Findings) >= 500 {
				r.Truncated = true
				return
			}
			target := nodes[key]
			route := append(slices.Clone(path), key)
			transfer := cross || last.Agent != target.Agent || last.Kind == "transfer"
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
			status := "blocked"
			if len(controls) == 0 && target.Kind == "sink" && target.Confidentiality == public && target.Effect == "allow" {
				status = "exposed"
				controls = []string{"permitted_egress"}
			}
			if len(controls) == 0 {
				continue
			}
			f := graphFinding{Status: status, Principal: nodes[path[0]].User, Revision: r.Revision, Path: route, Controls: controls, Approval: target.Effect == "require_approval", Handoff: transfer}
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
			key := f
			key.Revision = ""
			k, _ := json.Marshal(key)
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

func (r *graphReport) registered(a *accessPolicy) ([]graphProfile, []handoff) {
	var agents []graphProfile
	var links []handoff
	now := time.Now()
	ids := []string{}
	for id := range a.Grants {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		c := a.Grants[id]
		if !profileName.MatchString(id) || id != c.ID || c.Issuer != os.Getenv("AGENTBOUND_ISSUER") || !a.chain(c, now) {
			reason := "inactive or invalid grant"
			if c.Parent != "" {
				reason = "invalid delegation"
				if parent, ok := a.Grants[c.Parent]; ok {
					for _, scope := range c.Scopes {
						if !slices.Contains(parent.Scopes, scope) {
							reason = "excessive delegation " + scope.Tool + "/" + scope.Resource
							break
						}
					}
				}
				seen := map[string]bool{}
				for next := id; next != ""; next = a.Grants[next].Parent {
					if seen[next] {
						r.Cycles = append(r.Cycles, []string{id, next})
						break
					}
					seen[next] = true
					if _, ok := a.Grants[next]; !ok {
						r.Warnings = append(r.Warnings, id+" unresolved ancestor")
						break
					}
					if len(seen) > 16 {
						r.Truncated = true
						break
					}
				}
			}
			r.Excluded = append(r.Excluded, id+" "+reason)
			continue
		}
		if len(agents) >= 16 || len(c.Scopes) > 64 {
			r.Truncated = true
			continue
		}
		agents = append(agents, graphProfile{Agent: id, User: c.User, Tenant: c.Tenant, Task: c.Task, Scopes: c.Scopes, grant: &c})
	}
	for _, src := range agents {
		for _, scope := range src.Scopes {
			if scope.Tool != "flow_transfer" || !src.grant.Attested {
				continue
			}
			rule, ok := a.Transfers[scope.Resource]
			found := false
			for _, dst := range agents {
				d := dst.grant
				if ok && d.Tenant == src.Tenant && d.Tenant == rule.Tenant && d.User == rule.User && d.Agent == rule.Agent && d.Task == rule.Task && d.Session == rule.Session && d.Session != src.grant.Session && a.permits(*d, proposal{Tool: "flow_receive", Arguments: arguments{Resource: scope.Resource}}, false) {
					links = append(links, handoff{src.Agent + "/" + scope.Resource, d.ID})
					found = true
				}
			}
			if !found {
				r.Warnings = append(r.Warnings, src.Agent+" unresolved transfer "+scope.Resource)
			}
			if rule.PublicSHA != "" {
				r.Warnings = append(r.Warnings, "conditional release requires byte evidence "+scope.Resource)
			}
		}
	}
	return agents, links
}
