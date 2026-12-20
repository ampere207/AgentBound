package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// A reservation survives a crashed writer. Only the request that acquired it
// can advance the head. A stranded session needs independent investigation.
const historyDDL = `
CREATE TABLE IF NOT EXISTS agentbound_sessions (
 owner text PRIMARY KEY, head text NOT NULL DEFAULT '', busy text NOT NULL DEFAULT '', generation bigint NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS agentbound_decisions (
 id text PRIMARY KEY, owner text NOT NULL, generation bigint NOT NULL, previous text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), facts jsonb NOT NULL,
 UNIQUE(owner,generation));`

type historyKey struct{}
type history struct {
	Transfer   *transferRule
	Root       string
	Owner      string
	Head       string
	Generation int64
	Level      confidentiality
	Trust      integrity
	Sources    []string
	Until      time.Time
	Evidence   string
	Grant      string
	Request    string
	Turns      []string
	Policy     string
	Revision   string
	store      *auditStore
}

func digestOf(v any) string {
	raw, _ := json.Marshal(v)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func sessionHistory(ctx context.Context) *history {
	h, _ := ctx.Value(historyKey{}).(*history)
	return h
}
func ownerKey(d delegation) string {
	return digestOf([]string{d.Issuer, d.Tenant, d.User, d.Agent, d.Task, d.Session})
}

func beginHistory(ctx context.Context, a *invocationAudit, c delegation, d decision) (*history, error) {
	h := &history{Owner: ownerKey(c), Trust: trusted, store: a.store, Until: time.Unix(c.ExpiresAt, 0)}
	tx, e := a.store.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	var prior string
	var gen int64
	e = tx.QueryRowContext(ctx, `INSERT INTO agentbound_sessions(owner,busy) VALUES($1,$2)
 ON CONFLICT(owner) DO UPDATE SET busy=excluded.busy WHERE agentbound_sessions.busy=''
 RETURNING head,generation`, h.Owner, a.event.RequestID).Scan(&prior, &gen)
	if e != nil {
		return nil, e
	}
	var cached int64
	if a.store.cache.lookup(ctx, "session", h.Owner, &cached) && cached > gen {
		return nil, errProvenance
	}
	if gen > 0 {
		var b []byte
		e = tx.QueryRowContext(ctx, "SELECT facts FROM agentbound_decisions WHERE id=$1 AND owner=$2 AND generation=$3", prior, h.Owner, gen).Scan(&b)
		if e != nil || json.Unmarshal(b, h) != nil || h.Owner != ownerKey(c) || h.Generation != gen || !time.Now().Before(h.Until) {
			return nil, errProvenance
		}
		h.Until = minTime(h.Until, time.Unix(c.ExpiresAt, 0))
	}
	h.Root = a.event.RequestID
	h.Generation = gen + 1
	h.Head = prior
	h.Turns = nil
	h.Transfer = nil
	h.Request = a.event.RequestDigest
	h.Policy = d.PolicyRevision
	h.Revision = a.event.ToolRevision
	h.Grant = a.store.fingerprint("grant", []byte(c.ID))
	return h, tx.Commit()
}
func (h *history) finish(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, e := h.store.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	raw, e := json.Marshal(h)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO agentbound_decisions(id,owner,generation,previous,facts) VALUES($1,$2,$3,$4,$5)", id, h.Owner, h.Generation, h.Head, raw)
	if e != nil {
		return e
	}
	res, e := tx.ExecContext(ctx, "UPDATE agentbound_sessions SET busy='', head=$1,generation=$2 WHERE owner=$3 AND busy=$1 AND head=$4", id, h.Generation, h.Owner, h.Head)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return errors.New("lost reservation")
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	h.store.cache.hint(ctx, "session", h.Owner, h.Generation, time.Until(h.Until))
	return nil
}

func (h *history) join(data *flowData) error {
	if h == nil {
		return nil
	}
	if !time.Now().Before(h.Until) {
		return errProvenance
	}
	data.secrecy = max(h.Level, data.secrecy)
	data.integrity = min(h.Trust, data.integrity)
	data.provenance = append(slices.Clone(data.provenance), h.Sources...)
	slices.Sort(data.provenance)
	data.provenance = slices.Compact(data.provenance)
	if len(data.provenance) > 128 {
		return errProvenance
	}
	if data.expires.IsZero() || h.Until.Before(data.expires) {
		data.expires = h.Until
	}
	return nil
}

func (h *history) observe(id string, data flowData) {
	if h == nil {
		return
	}
	h.Sources = slices.Clone(data.provenance)
	h.Level = data.secrecy
	h.Trust = data.integrity
	h.Until = data.expires
	h.Evidence = digestOf([]string{h.Evidence, id, data.revision})
	h.Turns = append(h.Turns, h.Evidence)
}

// Transfers are separate, operator-defined capabilities. A release permits only
// the exact pre-reviewed bytes into a different session. It never cleans the
// source session or a model's other outputs.
type transferRule struct {
	Tenant    string `json:"tenant"`
	Agent     string `json:"agent"`
	User      string `json:"user"`
	Session   string `json:"session"`
	Task      string `json:"task"`
	Reason    string `json:"reason"`
	PublicSHA string `json:"release_sha256,omitempty"`
}

func (t transferRule) valid() bool {
	for _, s := range []string{t.Tenant, t.Agent, t.User, t.Session, t.Task, t.Reason} {
		if !profileName.MatchString(s) {
			return false
		}
	}
	return t.PublicSHA == "" || isHexSize(t.PublicSHA, 32)
}
func (f *flowRuntime) transfer(ctx context.Context, c delegation, p proposal) (json.RawMessage, error) {
	h := sessionHistory(ctx)
	if h == nil || !c.Attested || len(p.Arguments.Inputs) != 1 {
		return nil, errProvenance
	}
	policy, e := readAccess(f.accessPath)
	if e != nil || policy == nil || policy.revision != h.Policy || !policy.permits(c, p, false) {
		return nil, errProvenance
	}
	rule, ok := policy.Transfers[p.Arguments.Resource]
	if !ok || rule.Tenant != c.Tenant || rule.Session == c.Session || slices.Contains(policy.Sessions, rule.Session) {
		return nil, errProvenance
	}
	target := delegation{Issuer: c.Issuer, Agent: rule.Agent, User: rule.User, Tenant: rule.Tenant, Task: rule.Task, Session: rule.Session, ID: "recipient"}
	if !policy.permits(target, proposal{Tool: "flow_receive", Arguments: arguments{Resource: p.Arguments.Resource}}, false) {
		return nil, errProvenance
	}
	ids := decisionInputs(p.Arguments.Inputs, c.Context)
	data, text, e := f.resolve(ctx, ownerOf(c), ids)
	if e != nil {
		return nil, e
	}
	data.parents = ids
	data.text = text[0]
	data.revision = h.Policy
	if v := facts(ctx); v != nil {
		v.Transfer = &rule
		sum := sha256.Sum256([]byte(data.text))
		v.ReleaseDigest = hex.EncodeToString(sum[:])
	}
	if rule.PublicSHA != "" {
		sum := sha256.Sum256([]byte(data.text))
		if hex.EncodeToString(sum[:]) != rule.PublicSHA {
			return nil, errProvenance
		}
		data.secrecy = public
		data.integrity = trusted
	}
	data.provenance = append(data.provenance, "transfer/"+p.Arguments.Resource)
	h.Transfer = &rule
	return f.store(context.WithValue(ctx, historyKey{}, (*history)(nil)), ownerOf(target), time.Now(), c.ExpiresAt, data)
}
