package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const approvalLifetime = 2 * time.Minute

type approvalBinding struct {
	RegistryRevision    int64    `json:"registry_revision,omitempty"`
	Target              *target  `json:"target,omitempty"`
	Risk                string   `json:"risk"`
	Influence           string   `json:"influence,omitempty"`
	PublicContentSHA256 string   `json:"public_content_sha256,omitempty"`
	Kind                string   `json:"kind,omitempty"`
	Recipient           string   `json:"recipient,omitempty"`
	SHA                 string   `json:"head_sha,omitempty"`
	Sources             []string `json:"sources"`
	Confidentiality     string   `json:"confidentiality"`
	Integrity           string   `json:"integrity"`
	Tenant              string   `json:"tenant,omitempty"`
	Task                string   `json:"task,omitempty"`

	Context        []string `json:"context,omitempty"`
	Issuer         string   `json:"issuer"`
	Agent          string   `json:"agent"`
	User           string   `json:"user"`
	Session        string   `json:"session"`
	Proposal       proposal `json:"proposal"`
	Destination    string   `json:"destination"`
	ToolRevision   string   `json:"tool_revision"`
	PolicyRevision string   `json:"policy_revision"`
}

type approvalStore struct{ db *sql.DB }

type approvalRecord struct {
	ID        string          `json:"id"`
	Digest    string          `json:"digest"`
	Request   json.RawMessage `json:"request"`
	State     string          `json:"state"`
	ExpiresAt time.Time       `json:"expires_at"`
}

func (s approvalStore) init(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `SELECT pg_advisory_xact_lock(594135740); CREATE TABLE IF NOT EXISTS agentbound_approvals (
		id text PRIMARY KEY,
		digest text NOT NULL,
		request jsonb NOT NULL,
		state text NOT NULL CHECK (state IN ('pending', 'approved', 'consumed')),
		expires_at timestamptz NOT NULL
 ); DO $$ BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='agentbound_approvals'::regclass AND conname='agentbound_approvals_state_check') THEN
 ALTER TABLE agentbound_approvals DROP CONSTRAINT agentbound_approvals_state_check,
 ADD CONSTRAINT review_states CHECK (state IN ('pending','approved','consumed','rejected','cancelled'));
 END IF; END $$;
 CREATE TABLE IF NOT EXISTS agentbound_review_events (
 approval text NOT NULL, state text NOT NULL, actor text NOT NULL, reason text NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(approval,state));
 ALTER TABLE agentbound_review_events ADD COLUMN IF NOT EXISTS authority bytea; CREATE OR REPLACE VIEW agentbound_review_history AS
 SELECT approval,state,actor,reason,at FROM agentbound_review_events UNION ALL
 SELECT id,'expired','runtime','deadline',expires_at FROM agentbound_approvals WHERE expires_at<=now() AND state IN ('pending','approved');`+operationDDL)
	return err
}

func (s approvalStore) create(ctx context.Context, digest string, request []byte, expires time.Time) (string, error) {
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(key[:])
	_, err := s.db.ExecContext(ctx, `
		WITH created AS (INSERT INTO agentbound_approvals (id, digest, request, state, expires_at)
        VALUES ($1, $2, $3, 'pending', $4) RETURNING id)
        INSERT INTO agentbound_review_events(approval,state,actor,reason) SELECT id,'pending','runtime','review_requested' FROM created`, id, digest, json.RawMessage(request), expires)
	return id, err
}

func (s approvalStore) get(ctx context.Context, id string) (approvalRecord, error) {
	r := approvalRecord{ID: id}
	err := s.db.QueryRowContext(ctx, `
		SELECT digest, request, state, expires_at FROM agentbound_approvals
		WHERE id = $1 AND expires_at > clock_timestamp()`, id).
		Scan(&r.Digest, &r.Request, &r.State, &r.ExpiresAt)
	return r, err
}

func (s approvalStore) transition(ctx context.Context, id, digest, from, to string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE agentbound_approvals SET state = $1
		WHERE id = $2 AND digest = $3 AND state = $4 AND expires_at > clock_timestamp()`,
		to, id, digest, from)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

type approvalService struct {
	reviewFile string
	store      approvalStore
	reviewer   string
	flows      *flowRuntime
	broker     *credentialBroker
}

func (s *approvalService) review(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	actor, valid := s.who(r)
	if !valid {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"reason": "invalid_reviewer"})
		return
	}
	id := r.PathValue("id")
	if !isHexSize(id, 16) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if s.reviewFile != "" {
		record, err := s.store.get(ctx, id)
		if err != nil || !actor.permits(record.Request) {
			w.WriteHeader(403)
			return
		}
		if r.Method == "POST" {
			reason := r.Header.Get("X-Review-Reason")
			if len(r.Header.Values("X-Review-Reason")) != 1 || (reason != "verified" && reason != "risk" && reason != "withdrawn") {
				w.WriteHeader(400)
				return
			}
		}
	}
	if r.Method == http.MethodGet {
		record, err := s.store.get(ctx, id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			w.WriteHeader(http.StatusNotFound)
		case err != nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_ = json.NewEncoder(w).Encode(record)
		}
		return
	}
	matches := r.Header.Values("If-Match")
	if len(matches) != 1 || len(matches[0]) != 66 || matches[0][0] != '"' ||
		matches[0][65] != '"' || !isHexSize(matches[0][1:65], sha256.Size) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	from, to := "pending", "approved"
	switch r.URL.RawQuery {
	case "", "action=approve":
	case "action=reject":
		to = "rejected"
	case "action=cancel":
		from, to = "approved", "cancelled"
	default:
		w.WriteHeader(400)
		return
	}
	reason := r.Header.Get("X-Review-Reason")
	if reason != "verified" && reason != "risk" && reason != "withdrawn" {
		reason = "unspecified"
	}
	actor.TokenHash = ""
	proof, _ := json.Marshal(actor)
	result, err := s.store.db.ExecContext(ctx, `WITH changed AS (
 UPDATE agentbound_approvals SET state=$1 WHERE id=$2 AND digest=$3 AND state=$4 AND expires_at>clock_timestamp() RETURNING id)
 INSERT INTO agentbound_review_events(approval,state,actor,reason,authority) SELECT id,$1,$5,$6,$7 FROM changed`, to, id, matches[0][1:65], from, actor.Name, reason, proof)
	var n int64
	if err == nil {
		n, err = result.RowsAffected()
	}
	ok := n == 1
	switch {
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	case !ok:
		w.WriteHeader(http.StatusPreconditionFailed)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *approvalService) invoke(ctx context.Context, claims delegation, p proposal, ids []string, d decision) (int, decision) {
	deny := func(status int, reason string) (int, decision) {
		d.Decision, d.Reason = "deny", reason
		return status, d
	}
	if s == nil {
		return deny(http.StatusServiceUnavailable, "approvals_unavailable")
	}
	c := s.flows.connectors[p.Arguments.Resource]
	mcp := p.Tool == "mcp_call"
	server, name := s.flows.proxy.resolve(p.Arguments.Resource)
	if mcp && (server == nil || !server.isWrite(name) || !claims.Attested || len(claims.Context) > 0) {
		return deny(403, "unverified_mcp")
	}
	if !mcp && (p.Tool != "flow_deliver" || (c == nil && (p.Arguments.Resource != "sink/reviewed" || s.broker == nil)) || c != nil && !c.write()) {
		return deny(http.StatusForbidden, "approval_not_applicable")
	}
	if len(ids) > 1 || (len(ids) == 1 && !isHexSize(ids[0], 16)) {
		return deny(http.StatusBadRequest, "invalid_approval_id")
	}
	var data flowData
	var err error
	if mcp {
		h := sessionHistory(ctx)
		if h == nil || h.Level != public || h.Trust != trusted {
			return deny(403, "unverified_tool_selection")
		}
		data = flowData{integrity: trusted, expires: h.Until, provenance: h.Sources}
		_, err = s.flows.proxy.dispatch(ctx, p.Arguments, "", true, 0)
		if err != nil {
			return deny(403, "tool_unavailable")
		}
	} else {
		data, err = s.flows.prepareDelivery(ctx, claims, p.Arguments)
	}
	if err != nil {
		var reason *flowDenial
		if errors.As(err, &reason) {
			return deny(reason.status, reason.reason)
		}
		return deny(http.StatusServiceUnavailable, "delivery_unavailable")
	}
	binding := approvalBinding{Risk: "high", Tenant: claims.Tenant, Task: claims.Task, Context: claims.Context,
		Issuer: claims.Issuer, Agent: claims.Agent, User: claims.User, Session: claims.Session,
		Proposal: p, Sources: data.provenance, Confidentiality: [...]string{"public", "internal", "confidential", "restricted"}[data.secrecy], Integrity: "trusted",
		PolicyRevision: d.PolicyRevision,
	}
	if h := sessionHistory(ctx); h != nil {
		binding.Influence = h.Evidence
	}
	if mcp {
		binding.Kind = "mcp_call"
		binding.Destination = server.URL
		if binding.Destination == "" {
			binding.Destination = server.Name
		}
		binding.ToolRevision = server.identity()
		a := s.flows.proxy.audit
		if a == nil || a.db.QueryRowContext(ctx, "SELECT revision FROM agentbound_tools WHERE alias=$1 AND identity=$2 AND NOT quarantined", p.Arguments.Resource, binding.ToolRevision).Scan(&binding.RegistryRevision) != nil {
			return deny(403, "tool_unavailable")
		}
	} else if c != nil {
		if !c.matches(claims) {
			return deny(403, "target_mismatch")
		}
		binding.Target = &c.target
		content := sha256.Sum256([]byte(data.text))
		binding.PublicContentSHA256 = hex.EncodeToString(content[:])
		binding.Destination, binding.ToolRevision, binding.Kind, binding.Recipient, binding.SHA = c.URL, c.revision, c.Kind, c.Recipient, c.SHA
	} else {
		binding.Destination, binding.ToolRevision = s.broker.destination, reviewedSinkRevision
	}
	request, err := json.Marshal(binding)
	if err != nil {
		return deny(http.StatusServiceUnavailable, "approvals_unavailable")
	}
	hash := sha256.Sum256(request)
	digest := hex.EncodeToString(hash[:])
	cache, _ := s.flows.artifacts.(*redisArtifacts)
	if len(ids) == 0 {
		expires := minTime(data.expires, minTime(time.Now().Add(approvalLifetime), time.Unix(claims.ExpiresAt, 0)))
		id, err := s.store.create(ctx, digest, request, expires)
		if err != nil {
			return deny(http.StatusServiceUnavailable, "approvals_unavailable")
		}
		cache.hint(ctx, "approval", id, digest, min(30*time.Second, time.Until(expires)))
		d.ApprovalID = id
		return http.StatusAccepted, d
	}
	var prior string
	if cache.lookup(ctx, "replay", ids[0], &prior) || cache.lookup(ctx, "approval", ids[0], &prior) && prior != digest {
		return deny(403, "approval_invalid")
	}
	if time.Now().Unix() >= claims.ExpiresAt {
		return deny(403, "expired_grant")
	}
	if c != nil {
		if c.reserve(ctx) != nil {
			return deny(429, "connector_rate_limit")
		}
	}
	if !recheck(ctx) {
		return deny(403, "authority_changed")
	}
	if v := facts(ctx); v != nil {
		r := &reviewProof{Expected: digest, Binding: &binding}
		var raw []byte
		err = s.store.db.QueryRowContext(ctx, `SELECT digest,a.state,expires_at,clock_timestamp(),COALESCE(actor,''),authority FROM agentbound_approvals a LEFT JOIN agentbound_review_events b ON b.approval=a.id AND b.state='approved' WHERE a.id=$1`, ids[0]).Scan(&r.Digest, &r.State, &r.Expires, &r.At, &r.Actor, &raw)
		if err == nil {
			json.Unmarshal(raw, &r.Authority)
			v.Review = r
		}
	}
	ok, err := s.store.dispatch(ctx, ids[0], digest)
	if err != nil {
		return deny(http.StatusServiceUnavailable, "approvals_unavailable")
	}
	if !ok {
		return deny(http.StatusForbidden, "approval_invalid")
	}

	cache.hint(ctx, "replay", ids[0], digest, approvalLifetime)
	if h := sessionHistory(ctx); h != nil {
		ev := auditEvent{RequestID: h.Root, Stage: "dispatch", Decision: "allow", Operation: p.Tool, Resource: p.Arguments.Resource, Approval: h.store.fingerprint("approval", []byte(ids[0])), ToolRevision: binding.ToolRevision, PolicyRevision: d.PolicyRevision}
		if h.store.append(ctx, ev) != nil {
			_ = s.store.finish(ids[0], "rejected")
			return deny(503, "audit_unavailable")
		}
	}
	var result json.RawMessage
	if mcp {
		_, err = s.flows.proxy.dispatch(ctx, p.Arguments, ids[0], false, binding.RegistryRevision)
		result, _ = json.Marshal(map[string]string{"completed": p.Arguments.Resource, "operation_id": ids[0]})
	} else if c != nil {
		_, err = c.request(ctx, ids[0], data.text)
		result, _ = json.Marshal(map[string]string{"accepted_by": p.Arguments.Resource, "operation_id": ids[0]})
	} else {
		result, err = s.broker.deliver(ctx, data.text)
	}

	if err != nil {
		var limit *flowDenial
		if errors.Is(err, errPrecondition) || errors.Is(err, errAccess) || errors.Is(err, errToolQuarantined) || errors.Is(err, errToolArguments) || errors.As(err, &limit) {
			if s.store.finish(ids[0], "rejected") != nil {
				return deny(503, "delivery_uncertain")
			}
			if limit != nil {
				return deny(limit.status, limit.reason)
			}
			return deny(409, "dispatch_rejected")
		}
		_ = s.store.finish(ids[0], "uncertain")
		return deny(http.StatusBadGateway, "delivery_uncertain")
	}
	outcome := "confirmed"
	if c != nil && c.Kind == "graph_send" {
		outcome = "uncertain"
	}
	if s.store.finish(ids[0], outcome) != nil {
		return deny(503, "delivery_uncertain")
	}
	d.Decision, d.Reason, d.Result = "allow", "approved", result
	return http.StatusOK, d
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func isHexSize(s string, size int) bool {
	if len(s) != 2*size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func matchesBearer(r *http.Request, secret string) bool {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return false
	}
	scheme, candidate, ok := strings.Cut(headers[0], " ")
	// Both digests have fixed length irrespective of the provided token length.
	want, got := sha256.Sum256([]byte(secret)), sha256.Sum256([]byte(candidate))
	return ok && strings.EqualFold(scheme, "Bearer") && subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func configureApprovals(flows *flowRuntime) (*approvalService, error) {
	dsn := os.Getenv("AGENTBOUND_APPROVAL_DATABASE_URL")
	reviewer := os.Getenv("AGENTBOUND_REVIEWER_TOKEN")
	destination := os.Getenv("AGENTBOUND_REVIEWED_SINK_URL")
	token := os.Getenv("AGENTBOUND_SINK_TOKEN")
	file := os.Getenv("AGENTBOUND_REVIEWERS")
	if dsn == "" && file == "" && reviewer == "" && destination == "" && token == "" {
		return nil, nil
	}
	signingKey := os.Getenv("AGENTBOUND_DELEGATION_KEY")
	if dsn == "" || (flows.accessPath != "" && file == "") || (file != "" && reviewer != "") || (file == "" && (!isHexSize(reviewer, 32) || strings.EqualFold(reviewer, token))) ||
		strings.EqualFold(reviewer, signingKey) || strings.EqualFold(token, signingKey) {
		return nil, errors.New("set the approval database URL and distinct reviewer, signing and sink credentials")
	}
	var broker *credentialBroker
	var err error
	if destination != "" || token != "" || flows.accessPath == "" && len(flows.connectors) == 0 {
		broker, err = newCredentialBroker(destination, token)
		if err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid approval database configuration")
	}
	db.SetMaxOpenConns(8)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	store := approvalStore{db: db}
	if err := store.init(ctx); err != nil {
		_ = db.Close()
		return nil, errors.New("could not initialize approval database")
	}
	return &approvalService{reviewFile: file, store: store, reviewer: reviewer, flows: flows, broker: broker}, nil
}
