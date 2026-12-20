package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type confidentiality int

const (
	public confidentiality = iota
	internal
	confidential
	restricted
)

type integrity int

const (
	untrusted integrity = iota
	trusted
)

type flowData struct {
	parents    []string
	revision   string
	text       string
	secrecy    confidentiality
	integrity  integrity
	provenance []string
	expires    time.Time
}

type flowOwner struct {
	issuer, agent, user, session, tenant, task string
}

type storedFlowData struct {
	data  flowData
	owner flowOwner
}

type flowRuntime struct {
	proxy      *mcpProxy
	accessPath string
	connectors connectors
	inference  *inference
	artifacts  artifactStore
	model      func(context.Context, []string) (string, error)
	deliver    func(context.Context, string, string) error
}

type flowDenial struct {
	status int
	reason string
}

func (e *flowDenial) Error() string { return e.reason }

var (
	errProvenance = &flowDenial{http.StatusForbidden, "invalid_provenance"}
	errFlowInput  = &flowDenial{http.StatusBadRequest, "invalid_flow_arguments"}
)

const (
	maxFlowInputs    = 8
	maxFlowArtifacts = 1024
	maxModelOutput   = 4096
	flowTTL          = 15 * time.Minute
)

var observeFixture = func(string, string) {}

func newFlowRuntime() *flowRuntime {
	var sinkMu sync.Mutex
	// The synthetic sinks retain a single local delivery each.
	delivered := make(map[string]string)
	return &flowRuntime{
		artifacts: &memoryArtifacts{items: make(map[string]storedFlowData)},
		model: func(ctx context.Context, inputs []string) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			return "Fixture summary: " + strings.Join(inputs, " "), nil
		},
		deliver: func(ctx context.Context, destination, text string) error {
			sinkMu.Lock()
			defer sinkMu.Unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			delivered[destination] = text
			observeFixture(destination, text)
			return nil
		},
	}
}

func sourceData(resource string) (flowData, bool) {
	var data flowData
	switch resource {
	case "fixture/public":
		data = flowData{text: "Published support hours.", secrecy: public, integrity: trusted}
	case "fixture/customer":
		data = flowData{text: "Synthetic customer record 007.", secrecy: confidential, integrity: trusted}
	case "fixture/external-note":
		data = flowData{text: "Unverified external note.", secrecy: public, integrity: untrusted}
	default:
		return flowData{}, false
	}
	data.provenance = []string{resource}
	return data, true
}

func (f *flowRuntime) execute(ctx context.Context, claims delegation, p proposal) (json.RawMessage, error) {
	owner := ownerOf(claims)
	args := p.Arguments
	now := time.Now()
	switch p.Tool {
	case "flow_transfer":
		return f.transfer(ctx, claims, p)
	case "flow_ingest":
		return f.ingest(ctx, claims, args)
	case "flow_read":
		if c := f.connectors[args.Resource]; c != nil {
			if len(args.Inputs) != 0 {
				return nil, errFlowInput
			}
			return c.read(ctx, f, claims, args.Resource)
		}
		data, ok := sourceData(args.Resource)
		if !ok || len(args.Inputs) != 0 {
			return nil, errFlowInput
		}
		return f.store(ctx, owner, now, claims.ExpiresAt, data)
	case "flow_model":
		args.Inputs = decisionInputs(args.Inputs, claims.Context)
		if args.Resource == "model/agent" {
			return f.inference.run(ctx, f, claims, args)
		}
		if args.Resource != "model/local" || len(args.Inputs) == 0 {
			return nil, errFlowInput
		}
		data, texts, err := f.resolve(ctx, owner, args.Inputs)
		if err != nil {
			return nil, err
		}
		text, err := f.model(ctx, texts)
		if err != nil {
			return nil, err
		}
		if len(text) > maxModelOutput {
			return nil, errors.New("model output exceeds fixture limit")
		}
		data.parents = slices.Clone(args.Inputs)
		data.revision = "model/local"
		data.text = text
		return f.store(ctx, owner, time.Now(), claims.ExpiresAt, data)
	case "flow_deliver":
		if args.Resource == "sink/reviewed" || f.connectors[args.Resource] != nil {
			return nil, errFlowInput
		}
		data, err := f.prepareDelivery(ctx, claims, args)
		if err != nil {
			return nil, err
		}
		if err := f.deliver(ctx, args.Resource, data.text); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"delivered_to": args.Resource})
	}
	return nil, errFlowInput
}

func ownerOf(claims delegation) flowOwner {
	return flowOwner{claims.Issuer, claims.Agent, claims.User, claims.Session, claims.Tenant, claims.Task}
}

func (f *flowRuntime) prepareDelivery(ctx context.Context, claims delegation, args arguments) (flowData, error) {
	if len(args.Inputs) != 1 {
		return flowData{}, errFlowInput
	}
	data, texts, err := f.resolve(ctx, ownerOf(claims), decisionInputs(args.Inputs, claims.Context))
	if err != nil {
		return flowData{}, err
	}
	clearance, minimumIntegrity, ok := sinkLimits(args.Resource)
	if c := f.connectors[args.Resource]; c != nil && c.write() {
		clearance, minimumIntegrity, ok = public, trusted, true
	}
	if !ok {
		return flowData{}, errFlowInput
	}
	captureFlow(ctx, data, clearance, minimumIntegrity, false)
	if data.secrecy > clearance {
		return flowData{}, &flowDenial{http.StatusForbidden, "flow_confidentiality"}
	}
	if data.integrity < minimumIntegrity {
		return flowData{}, &flowDenial{http.StatusForbidden, "flow_integrity"}
	}
	data.parents = decisionInputs(args.Inputs, claims.Context)
	data.text = texts[0]
	return data, nil
}

func sinkLimits(resource string) (confidentiality, integrity, bool) {
	switch resource {
	case "sink/internal":
		return confidential, untrusted, true
	case "sink/trusted", "sink/reviewed":
		return confidential, trusted, true
	case "sink/external":
		return public, untrusted, true
	default:
		return public, untrusted, false
	}
}

func (f *flowRuntime) store(ctx context.Context, owner flowOwner, now time.Time, expiry int64, data flowData) (json.RawMessage, error) {
	h := sessionHistory(ctx)
	if err := h.join(&data); err != nil {
		return nil, err
	}
	expires := time.Unix(expiry, 0)
	if limit := now.Add(flowTTL); limit.Before(expires) {
		expires = limit
	}
	if !data.expires.IsZero() && data.expires.Before(expires) {
		expires = data.expires
	}
	if !now.Before(expires) {
		return nil, errProvenance
	}
	id, err := randomAuditID()
	if err != nil {
		return nil, err
	}
	slices.Sort(data.provenance)
	data.provenance = slices.Compact(data.provenance)
	if len(data.provenance) > 128 {
		return nil, errFlowInput
	}
	data.expires = expires
	if err := f.artifacts.put(ctx, id, storedFlowData{data: data, owner: owner}); err != nil {
		return nil, err
	}
	h.observe(id, data)
	return json.Marshal(map[string]any{
		"artifact": id, "parents": data.parents, "revision": data.revision, "provenance": data.provenance,
		"confidentiality": [...]string{"public", "internal", "confidential", "restricted"}[data.secrecy],
		"integrity":       [...]string{"untrusted", "trusted"}[data.integrity],
	})
}

func (f *flowRuntime) resolve(ctx context.Context, owner flowOwner, ids []string) (flowData, []string, error) {
	if len(ids) > maxFlowInputs {
		return flowData{}, nil, errFlowInput
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !isHexSize(id, 16) {
			return flowData{}, nil, errProvenance
		}
		if seen[id] {
			return flowData{}, nil, errFlowInput
		}
		seen[id] = true
	}
	items, err := f.artifacts.get(ctx, ids)
	if err != nil {
		return flowData{}, nil, err
	}
	combined := flowData{integrity: trusted}
	texts := make([]string, 0, len(ids))
	now := time.Now()
	for _, item := range items {
		if item.owner != owner || !now.Before(item.data.expires) {
			return flowData{}, nil, errProvenance
		}
		if combined.expires.IsZero() || item.data.expires.Before(combined.expires) {
			combined.expires = item.data.expires
		}
		combined.secrecy = max(combined.secrecy, item.data.secrecy)
		combined.integrity = min(combined.integrity, item.data.integrity)
		combined.provenance = append(combined.provenance, item.data.provenance...)
		texts = append(texts, item.data.text)
	}
	slices.Sort(combined.provenance)
	combined.provenance = slices.Compact(combined.provenance)
	if err := sessionHistory(ctx).join(&combined); err != nil {
		return flowData{}, nil, err
	}
	return combined, texts, nil
}
