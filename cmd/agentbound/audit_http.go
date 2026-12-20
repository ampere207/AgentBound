package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

type invocationAudit struct {
	facts *evidence
	store *auditStore
	event auditEvent
}

func startAudit(store *auditStore, w http.ResponseWriter, operation string) (*invocationAudit, error) {
	if store == nil {
		return nil, nil
	}
	id, err := randomAuditID()
	if err != nil {
		return nil, err
	}
	w.Header().Set("X-AgentBound-Request-ID", id)
	return &invocationAudit{store: store, event: auditEvent{RequestID: id, Operation: operation}}, nil
}

func (a *invocationAudit) bind(claims delegation, p proposal, pin string, approvalIDs []string) {
	if a == nil {
		return
	}
	a.event.Tenant, a.event.Task = claims.Tenant, claims.Task
	a.event.Issuer, a.event.Agent, a.event.User, a.event.Session = claims.Issuer, claims.Agent, claims.User, claims.Session
	switch p.Tool {
	case "flow_transfer", "flow_ingest", "mcp_call", "fixture_read", "flow_read", "flow_model", "flow_deliver":
		a.event.Operation = p.Tool
	default:
		a.event.Operation = "unknown_tool"
	}
	switch p.Arguments.Resource {
	case "public/welcome", "fixture/customer", "fixture/public", "fixture/external-note",
		"context/attachment", "context/history", "context/user", "context/unknown", "context/document", "context/memory", "context/message", "model/local", "model/agent", "sink/internal", "sink/external", "sink/trusted", "sink/reviewed":
		a.event.Resource = p.Arguments.Resource
	}
	switch {
	case p.Tool == "fixture_read":
		a.event.ToolRevision = pin
	case p.Tool == "flow_deliver" && p.Arguments.Resource == "sink/reviewed":
		a.event.ToolRevision = reviewedSinkRevision
	case a.event.Operation != "unknown_tool":
		a.event.ToolRevision = "flow-v1"
	}
	normalized, _ := json.Marshal(p)
	a.event.RequestDigest = a.store.fingerprint("request", normalized)
	for _, input := range decisionInputs(p.Arguments.Inputs, claims.Context) {
		if isHexSize(input, 16) {
			a.event.Inputs = append(a.event.Inputs, a.store.fingerprint("artifact", []byte(input)))
		}
	}
	if len(approvalIDs) == 1 && isHexSize(approvalIDs[0], 16) {
		a.event.Approval = a.store.fingerprint("approval", []byte(approvalIDs[0]))
	}
}

func (a *invocationAudit) record(ctx context.Context, stage string, status int, d decision) bool {
	if a == nil {
		return true
	}
	e := a.event
	if a.facts != nil {
		if d.ApprovalID != "" {
			a.facts.OperationID = d.ApprovalID
		}
		raw, err := json.Marshal(a.facts.minimum())
		if err != nil {
			return false
		}
		e.protected = raw
		e.Facts = digestOf(raw)
	}
	e.Stage, e.Status, e.Decision, e.Reason, e.PolicyRevision = stage, status, d.Decision, d.Reason, d.PolicyRevision
	if d.ApprovalID != "" {
		e.Approval = a.store.fingerprint("approval", []byte(d.ApprovalID))
	}
	if status == http.StatusOK && (e.Operation == "flow_transfer" || e.Operation == "mcp_call" || e.Operation == "flow_ingest" || e.Operation == "flow_read" || e.Operation == "flow_model") {
		var metadata struct {
			Confidentiality string
			Integrity       string
			Revision        string   `json:"revision"`
			Artifact        string   `json:"artifact"`
			Sources         []string `json:"provenance"`
		}
		if json.Unmarshal(d.Result, &metadata) == nil && isHexSize(metadata.Artifact, 16) {
			if metadata.Revision != "" {
				e.ToolRevision = metadata.Revision
			}
			e.Confidentiality, e.Integrity = metadata.Confidentiality, metadata.Integrity
			e.Artifact = a.store.fingerprint("artifact", []byte(metadata.Artifact))
			for _, source := range metadata.Sources {
				if _, ok := sourceData(source); ok || strings.HasPrefix(source, "mcp/") || strings.HasPrefix(source, "transfer/") || strings.HasPrefix(source, "enterprise/") || strings.HasPrefix(source, "context/") || source == "agent/task" {
					e.Sources = append(e.Sources, source)
				}
			}
		}
	}
	// Persist the outcome even if the client has disconnected.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := a.store.append(ctx, e); err != nil {
		log.Printf("audit write failed for request %s", e.RequestID)
		return false
	}
	return true
}

type reviewBuffer struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (b *reviewBuffer) Header() http.Header            { return b.header }
func (b *reviewBuffer) WriteHeader(status int)         { b.status = status }
func (b *reviewBuffer) Write(data []byte) (int, error) { return b.body.Write(data) }

func auditReview(store *auditStore, service *approvalService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := startAudit(store, w, "approval_review")
		if err != nil {
			http.Error(w, "audit_unavailable", http.StatusServiceUnavailable)
			return
		}
		if a == nil {
			service.review(w, r)
			return
		}
		id := r.PathValue("id")
		if isHexSize(id, 16) {
			a.event.Approval = store.fingerprint("approval", []byte(id))
		}
		if actor, ok := service.who(r); ok {
			a.event.User = actor.Name
			switch reason := r.Header.Get("X-Review-Reason"); reason {
			case "verified", "risk", "withdrawn":
				a.event.ReviewReason = reason
			default:
				a.event.ReviewReason = "unspecified"
			}
			if r.Method == http.MethodPost && !a.record(r.Context(), "attempt", 0, decision{Decision: "review"}) {
				http.Error(w, "audit_unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		b := &reviewBuffer{header: make(http.Header), status: http.StatusOK}
		service.review(b, r)
		result := decision{Decision: "deny", Reason: "review_rejected"}
		if b.status == http.StatusNoContent {
			result = decision{Decision: "allow", Reason: "approval_granted"}
			switch r.URL.RawQuery {
			case "action=reject":
				result.Reason = "approval_rejected"
			case "action=cancel":
				result.Reason = "approval_cancelled"
			}
		} else if b.status == http.StatusOK {
			result = decision{Decision: "allow", Reason: "approval_inspected"}
		} else if b.status >= 500 {
			result.Reason = "review_unavailable"
		}
		if !a.record(r.Context(), "outcome", b.status, result) {
			http.Error(w, "audit_outcome_unavailable", http.StatusServiceUnavailable)
			return
		}
		for name, values := range b.header {
			w.Header()[name] = values
		}
		w.WriteHeader(b.status)
		_, _ = w.Write(b.body.Bytes())
	}
}
