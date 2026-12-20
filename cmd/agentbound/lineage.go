package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Untrusted API content may never assert its own trust or classification.
func (f *flowRuntime) ingest(ctx context.Context, c delegation, args arguments) (json.RawMessage, error) {
	if len(args.Inputs) != 0 || strings.TrimSpace(args.Task) == "" {
		return nil, errFlowInput
	}
	switch args.Resource {
	case "context/attachment", "context/history", "context/user", "context/unknown", "context/document", "context/memory", "context/message":
	default:
		return nil, errFlowInput
	}
	return f.store(ctx, ownerOf(c), time.Now(), c.ExpiresAt, flowData{text: args.Task, secrecy: confidential, integrity: untrusted, provenance: []string{args.Resource}})
}

func (f *flowRuntime) captureMCP(ctx context.Context, c delegation, p *mcpProxy, a arguments) (json.RawMessage, error) {
	if p == nil {
		return nil, errToolArguments
	}
	alias, name, _ := strings.Cut(a.Resource, "__")
	server := p.Servers[alias]
	if server == nil {
		return nil, errToolArguments
	}
	result, e := p.call(ctx, a)
	if e != nil {
		return nil, e
	}
	var reply struct {
		IsError bool              `json:"isError"`
		Content []json.RawMessage `json:"content"`
	}
	if len(result) > 32768 || json.Unmarshal(result, &reply) != nil || reply.IsError || reply.Content == nil {
		return nil, &flowDenial{502, "invalid_tool_result"}
	}
	level := confidential
	if v, ok := server.Labels[name]; ok {
		level = v
	}
	return f.store(ctx, ownerOf(c), time.Now(), c.ExpiresAt, flowData{text: string(result), secrecy: level, integrity: untrusted, provenance: []string{"mcp/" + a.Resource}, revision: server.Pins[name]})
}

// Bind the exact content selected by an inference to all context visible to
// that inference. Never return a bare selected parent as the decision.
func (f *flowRuntime) decisionArtifact(ctx context.Context, c delegation, data flowData, parents []string, text string) (json.RawMessage, error) {
	data.text = text
	data.parents = slices.Clone(parents)
	data.integrity = untrusted
	data.revision = "model/agent"
	return f.store(ctx, ownerOf(c), time.Now(), c.ExpiresAt, data)
}

// Context references are set by the issuer for a decision-scoped delegation.
// The caller can add inputs but cannot discard the mandatory ones.
func decisionInputs(inputs, mandatory []string) []string {
	out := slices.Clone(inputs)
	for _, id := range mandatory {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}
