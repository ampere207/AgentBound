package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

// Protected replay inputs are kept outside the operator event stream. Never
// capture task text, responses, bearer tokens, transport clients or credentials.
type replayKey struct{}
type flowCheck struct {
	Level, Limit   confidentiality
	Trust, Minimum integrity
	Provider       bool
}
type reviewProof struct {
	Digest, Expected, State, Actor string
	At, Expires                    time.Time
	Authority                      *reviewAuthority
	Binding                        *approvalBinding
}
type evidence struct {
	OperationID        string
	RequestID          string
	Issuer             string
	RedactedParams     bool
	Transfer           *transferRule
	ReleaseDigest      string
	At                 time.Time
	Module             string
	Claims             delegation
	Session            string
	Request            proposal
	Access             *accessPolicy
	Revision           string
	Registered         bool
	Connector          *connector
	Pin                string
	Definition         json.RawMessage
	Write, Quarantined bool
	Checks             []flowCheck
	Review             *reviewProof
}

func facts(ctx context.Context) *evidence { v, _ := ctx.Value(replayKey{}).(*evidence); return v }
func captureFlow(ctx context.Context, data flowData, limit confidentiality, minimum integrity, provider bool) {
	if v := facts(ctx); v != nil {
		v.Checks = append(v.Checks, flowCheck{data.secrecy, limit, data.integrity, minimum, provider})
	}
}

type verdict struct {
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Matches bool   `json:"matches"`
}

func unknown(s string) verdict { return verdict{"unverifiable", s, false} }

// No live configuration, authentication, discovery or execution entry points.
// Only the embedded, reviewed rule module can run. Other versions need their
// corresponding replay binary.
func reconstruct(ctx context.Context, e auditEvent, v *evidence) verdict {
	if v == nil || e.Gate == "" || v.Module != policyModule || e.Stage != "outcome" || v.Request.Tool != e.Operation || v.At.IsZero() {
		return unknown("missing facts or unsupported rule revision")
	}
	q, err := rego.New(rego.Query("data.agentbound.decision"), rego.Module("policy.rego", policyModule), rego.StrictBuiltinErrors(true)).PrepareForEval(ctx)
	if err != nil {
		return unknown("rules unavailable")
	}
	rules := policy{query: q}
	c, p := v.Claims, v.Request
	if c.Issuer == "" || c.Issuer != v.Issuer || v.RequestID != e.RequestID || c.Audience != audience || c.NotBefore > v.At.Unix() || c.ExpiresAt <= v.At.Unix() {
		return unknown("authority time or issuer missing")
	}
	if v.RedactedParams {
		return unknown("unapproved argument values omitted")
	}
	if v.Access != nil {
		rules.snapshot = v.Access
		rules.snapshot.revision = v.Revision
		rules.accessPath = "archived"
		if v.Registered && !v.Access.chain(c, v.At) {
			return verdict{"diverged", "historical grant chain rejected", false}
		}
	} else if v.Registered || v.Revision != policyRevision {
		return unknown("missing registration or access rules")
	}
	if v.Connector != nil {
		rules.connectors = connectors{p.Arguments.Resource: v.Connector}
	}
	if p.Tool == "mcp_call" {
		id, name, ok := strings.Cut(p.Arguments.Resource, "__")
		if !ok || v.Pin == "" {
			return unknown("missing tool registration")
		}
		server := &mcpServer{ReadOnly: !v.Write, Pins: map[string]string{name: v.Pin}}
		if v.Write {
			server.Writes = []string{name}
		}
		rules.proxy = &mcpProxy{Servers: map[string]*mcpServer{id: server}}
	}
	d, err := rules.evaluate(ctx, c, v.Session, p)
	if err != nil {
		return unknown("policy input unavailable")
	}
	if d.Decision != e.Gate {
		return verdict{"diverged", "policy gate differs", false}
	}
	result := func(decision, why string) verdict {
		if decision != e.Decision || why != e.Reason {
			return verdict{"diverged", "reconstructed " + decision + " / " + why, false}
		}
		return verdict{"matched", why, true}
	}
	if d.Decision == "deny" {
		return result("deny", d.Reason)
	}
	if v.Access != nil && !c.Attested && (d.Decision == "require_approval" || p.Tool == "flow_transfer" || p.Tool == "flow_deliver" && p.Arguments.Resource != "sink/internal") {
		return result("deny", "unattested_decision")
	}
	if p.Tool == "mcp_call" {
		if len(v.Definition) == 0 {
			return unknown("missing observed definition")
		}
		pin, schema, err := toolDefinition(v.Definition, strings.SplitN(p.Arguments.Resource, "__", 2)[1])
		if err != nil || pin != v.Pin || v.Quarantined {
			if v.Write {
				return result("deny", "tool_unavailable")
			}
			return result("deny", "tool_quarantined")
		}
		compiled, err := compileToolSchema(schema)
		if err != nil {
			return unknown("unsupported schema")
		}
		if compiled.Validate(p.Arguments.Params) != nil {
			if v.Write {
				return result("deny", "tool_unavailable")
			}
			return result("deny", "tool_schema_mismatch")
		}
	}
	if (p.Tool == "flow_deliver" || p.Arguments.Resource == "model/agent") && len(v.Checks) == 0 {
		return unknown("missing data flow evidence")
	}
	for _, f := range v.Checks {
		if f.Level > f.Limit {
			if f.Provider {
				return result("deny", "model_clearance")
			}
			return result("deny", "flow_confidentiality")
		}
		if f.Trust < f.Minimum {
			return result("deny", "flow_integrity")
		}
	}
	if d.Decision == "require_approval" {
		if e.Status == 202 {
			return result(d.Decision, d.Reason)
		}
		r := v.Review
		if r == nil || r.Binding == nil {
			return unknown("missing consumption evidence")
		}
		if digestOf(r.Binding.Proposal) != digestOf(p) || r.Binding.User != c.User || r.Binding.Session != c.Session || r.Binding.Tenant != c.Tenant || r.Binding.Agent != c.Agent || r.Binding.Task != c.Task || r.Binding.PolicyRevision != v.Revision {
			return verdict{"diverged", "review binding changed", false}
		}
		if r.Expected != digestOf(r.Binding) || r.State != "approved" || r.Digest != r.Expected || !r.At.Before(r.Expires) {
			return result("deny", "approval_invalid")
		}
		if v.Registered || r.Authority != nil {
			if r.Authority == nil {
				return unknown("missing reviewer evidence")
			}
			raw, _ := json.Marshal(r.Binding)
			if r.Actor != r.Authority.Name || !r.Authority.permits(raw) {
				return verdict{"diverged", "ineligible reviewer", false}
			}
		}
		if e.Status != 200 {
			return unknown("dispatch outcome outside authorization replay")
		}
		return result("allow", "approved")
	}
	if p.Tool == "flow_transfer" {
		if v.Transfer == nil || v.Access == nil {
			return unknown("missing transfer authority")
		}
		t := *v.Transfer
		dst := delegation{Tenant: t.Tenant, Agent: t.Agent, User: t.User, Session: t.Session, Task: t.Task, ID: "recipient"}
		if v.Access.Transfers[p.Arguments.Resource] != t || c.Tenant != t.Tenant || c.Session == t.Session || !v.Access.permits(dst, proposal{Tool: "flow_receive", Arguments: arguments{Resource: p.Arguments.Resource}}, false) || t.PublicSHA != "" && v.ReleaseDigest != t.PublicSHA {
			return verdict{"diverged", "transfer authority or release mismatch", false}
		}
	}
	if e.Status != 200 {
		return unknown("missing runtime failure evidence")
	}
	return result(d.Decision, d.Reason)
}

func validFacts(e auditEvent, b []byte) bool {
	if e.Facts == "" {
		return b == nil
	}
	return len(b) > 0 && digestOf(b) == e.Facts
}

// Keep only the applicable bindings, delegation chain and transfer rule.
// Never persist arbitrary denied MCP argument values.
func (v evidence) minimum() evidence {
	if v.Access == nil {
		return v
	}
	a := *v.Access
	a.Grants = map[string]delegation{}
	for id := v.Claims.ID; id != "" && len(a.Grants) < 16; {
		c, ok := v.Access.Grants[id]
		if !ok {
			break
		}
		a.Grants[id] = c
		id = c.Parent
	}
	a.Roles = map[string][]permission{}
	a.Bindings = nil
	a.Transfers = nil
	t, has := v.Access.Transfers[v.Request.Arguments.Resource]
	if has {
		a.Transfers = map[string]transferRule{v.Request.Arguments.Resource: t}
	}
	for _, b := range v.Access.Bindings {
		if b.Tenant != v.Claims.Tenant || !(b.User == v.Claims.User && b.Agent == v.Claims.Agent || has && b.User == t.User && b.Agent == t.Agent) {
			continue
		}
		a.Bindings = append(a.Bindings, b)
		for _, role := range b.Roles {
			a.Roles[role] = v.Access.Roles[role]
		}
	}
	if v.Request.Tool == "mcp_call" && !a.permits(v.Claims, v.Request, false) {
		v.RedactedParams = true
		v.Request.Arguments.Params = nil
	}
	v.Access = &a
	return v
}
