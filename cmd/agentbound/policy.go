package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed policy.rego
var policyModule string

const policyRevision = "fixture-v5"

type policy struct {
	query rego.PreparedEvalQuery
}

func newPolicy(ctx context.Context) (policy, error) {
	query, err := rego.New(
		rego.Query("data.agentbound.decision"),
		rego.Module("policy.rego", policyModule),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(ctx)
	return policy{query: query}, err
}

func (p policy) evaluate(ctx context.Context, claims delegation, session string, request proposal) (decision, error) {
	results, err := p.query.Eval(ctx, rego.EvalInput(map[string]any{
		"delegation": claims,
		"session":    session,
		"proposal":   request,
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
	return decision{Decision: effect, Reason: reason, PolicyRevision: policyRevision}, nil
}
