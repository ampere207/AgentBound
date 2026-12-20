package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// agentInvocation is installed only by the authenticated gateway. Nested
// reads re-enter /v1/invoke to recheck revocation, role, scope and audit.
type agentInvocation struct {
	connectors connectors
	proxy      *mcpProxy
	request    *http.Request
	invoke     http.Handler
}
type invocationKey struct{}
type nestedKey struct{}

func isNested(ctx context.Context) bool { return ctx.Value(nestedKey{}) == true }

func (a *agentInvocation) readProposal(scope capability, clearance confidentiality) (proposal, bool) {
	p := proposal{Tool: scope.Tool, Arguments: arguments{Resource: scope.Resource}}
	if scope.Tool == "flow_read" {
		if a != nil {
			if c := a.connectors[scope.Resource]; c != nil {
				level, _ := c.labels()
				return p, !c.write() && clearance >= level
			}
		}
		src, ok := sourceData(scope.Resource)
		return p, ok && src.secrecy <= clearance
	}
	if a == nil || a.proxy == nil || scope.Tool != "mcp_call" {
		return p, false
	}
	alias, name, ok := strings.Cut(scope.Resource, "__")
	server := a.proxy.Servers[alias]
	if !ok || server == nil || server.AgentReads[name] == nil {
		return p, false
	}
	level, ok := server.Labels[name]
	if !ok {
		level = confidential
	}
	p.Arguments.Params = server.AgentReads[name]
	return p, level <= clearance
}

func (a *agentInvocation) invokeRead(ctx context.Context, p proposal) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", errFlowInput
	}
	req := a.request.Clone(context.WithValue(ctx, nestedKey{}, true))
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	out := &reviewBuffer{header: http.Header{}, status: 200}
	a.invoke.ServeHTTP(out, req)
	var d decision
	if json.Unmarshal(out.body.Bytes(), &d) != nil || out.status != 200 || d.Decision != "allow" {
		return "", &flowDenial{403, "agent_tool_denied"}
	}
	var meta struct{ Artifact string }
	if json.Unmarshal(d.Result, &meta) != nil || !isHexSize(meta.Artifact, 16) {
		return "", errProvenance
	}
	return meta.Artifact, nil
}
