package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"

	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed policy.rego
var policyModule string

const policyRevision = "agent-v13"

type policy struct {
	proxy      *mcpProxy
	connectors connectors
	accessPath string
	snapshot   *accessPolicy
	query      rego.PreparedEvalQuery
}

func newPolicy(ctx context.Context) (policy, error) {
	query, err := rego.New(
		rego.Query("data.agentbound.decision"),
		rego.Module("policy.rego", policyModule),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(ctx)
	if err != nil {
		return policy{}, err
	}
	path := os.Getenv("AGENTBOUND_ACCESS_POLICY")
	if _, err := readAccess(path); err != nil {
		return policy{}, err
	}
	all, e := loadConnectors(os.Getenv("AGENTBOUND_CONNECTORS"))
	if e != nil || len(all) > 0 && path == "" {
		return policy{}, errConnector
	}
	return policy{query: query, accessPath: path, connectors: all}, nil
}

func (p policy) evaluate(ctx context.Context, claims delegation, session string, request proposal) (decision, error) {
	mode := ""
	if request.Tool == "mcp_call" && p.proxy != nil {
		server, tool := p.proxy.resolve(request.Arguments.Resource)
		if server == nil || (!server.ReadOnly && !server.isWrite(tool)) {
			return decision{Decision: "deny", Reason: "unclassified_mcp", PolicyRevision: policyRevision}, nil
		}
		if server.isWrite(tool) {
			mode = "mcp_write"
		}
	}
	if c := p.connectors[request.Arguments.Resource]; c != nil {
		if !c.matches(claims) {
			return decision{Decision: "deny", Reason: "target_mismatch", PolicyRevision: policyRevision}, nil
		}
		mode = "read"
		if c.write() {
			mode = "write"
		}
	}
	results, err := p.query.Eval(ctx, rego.EvalInput(map[string]any{
		"managed": p.accessPath != "", "connector": mode, "delegation": claims,
		"session":  session,
		"proposal": request,
	}))
	if err != nil {
		return decision{}, fmt.Errorf("evaluate policy: %w", err)
	}
	if len(results) != 1 || len(results[0].Expressions) != 1 {
		return decision{}, errors.New("missing policy decision")
	}
	value, ok := results[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return decision{}, errors.New("invalid policy decision")
	}
	effect, _ := value["effect"].(string)
	reason, _ := value["reason"].(string)
	if (effect != "allow" && effect != "deny" && effect != "require_approval") || reason == "" {
		return decision{}, errors.New("invalid policy decision")
	}
	revision := policyRevision
	a := p.snapshot
	if a == nil {
		a, err = readAccess(p.accessPath)
		if err != nil {
			return decision{}, err
		}
	}
	if v := facts(ctx); v != nil && v.Access == nil {
		v.Access = a
	}
	if a != nil {
		revision = a.revision
		if !a.active(claims) {
			effect, reason = "deny", "inactive_grant"
		} else if effect != "deny" && !a.permits(claims, request, request.Tool == "mcp_call" && request.Arguments.Params == nil) {
			effect, reason = "deny", "access_policy"
		}
	}
	return decision{Decision: effect, Reason: reason, PolicyRevision: revision}, nil
}
