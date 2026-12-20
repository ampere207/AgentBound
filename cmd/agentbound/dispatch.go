package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const operationDDL = `
 ALTER TABLE agentbound_approvals ADD COLUMN IF NOT EXISTS delivery text NOT NULL DEFAULT 'pending',
 ADD COLUMN IF NOT EXISTS dispatched_at timestamptz, ADD COLUMN IF NOT EXISTS reconciled_at timestamptz,
 ADD COLUMN IF NOT EXISTS receipt text, ADD COLUMN IF NOT EXISTS created_at timestamptz DEFAULT now(),
 ADD COLUMN IF NOT EXISTS finished_at timestamptz;
 UPDATE agentbound_approvals SET delivery='uncertain' WHERE state='consumed' AND delivery='pending';
 CREATE INDEX IF NOT EXISTS agentbound_dispatch_digest ON agentbound_approvals(digest);
 CREATE OR REPLACE VIEW agentbound_operations AS SELECT id,digest,CASE
 WHEN state IN ('rejected','cancelled') THEN 'rejected'
 WHEN state IN ('pending','approved') AND expires_at<=now() THEN 'expired'
 WHEN delivery='dispatched' AND dispatched_at<now()-interval '2 minutes' THEN 'uncertain'
 ELSE delivery END AS outcome,dispatched_at,reconciled_at,receipt FROM agentbound_approvals;`
const quotaDDL = `
CREATE TABLE IF NOT EXISTS agentbound_quota (
 resource text PRIMARY KEY, started timestamptz NOT NULL, used int NOT NULL);`

func (s approvalStore) dispatch(ctx context.Context, id, digest string) (bool, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,1))", digest); e != nil {
		return false, e
	}
	result, e := tx.ExecContext(ctx, `WITH consumed AS (UPDATE agentbound_approvals AS candidate SET state='consumed', delivery='dispatched', dispatched_at=clock_timestamp()
 WHERE id=$1 AND digest=$2 AND state='approved' AND expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT FROM agentbound_approvals WHERE digest=$2 AND (delivery IN ('uncertain','dispatched') OR delivery='confirmed' AND finished_at>=candidate.created_at)) RETURNING id)
 INSERT INTO agentbound_review_events(approval,state,actor,reason) SELECT id,'consumed','runtime','dispatch' FROM consumed`, id, digest)
	if e != nil {
		return false, e
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 {
		return false, e
	}
	return true, tx.Commit()
}

func (s approvalStore) finish(id, outcome string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, e := s.db.ExecContext(ctx, "UPDATE agentbound_approvals SET delivery=$2,finished_at=clock_timestamp() WHERE id=$1 AND delivery='dispatched'", id, outcome)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return errAccess
	}
	return nil
}
func (a *auditStore) reserve(ctx context.Context, key string, limit int) error {
	var used int
	e := a.db.QueryRowContext(ctx, `INSERT INTO agentbound_quota AS q VALUES($1,now(),1) ON CONFLICT(resource) DO UPDATE
 SET started=CASE WHEN q.started<=now()-interval '1 minute' THEN now() ELSE q.started END,
 used=CASE WHEN q.started<=now()-interval '1 minute' THEN 1 ELSE q.used+1 END
 WHERE q.started<=now()-interval '1 minute' OR q.used<$2 RETURNING used`, key, limit).Scan(&used)
	if errors.Is(e, sql.ErrNoRows) {
		return &flowDenial{429, "shared_quota"}
	}
	return e
}

func secureEndpoint(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path != "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
func evidenceClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func boundedReply(r *http.Response, v any) error {
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 16385))
	if e != nil || r.StatusCode != 200 || len(b) > 16384 || strictDecode(b, v) != nil {
		return errConnector
	}
	return nil
}

// The evidence endpoint is configured by the operator and independently
// authenticates service receipts. No caller-supplied status is trusted.
func (s approvalStore) reconcile(ctx context.Context, id, endpoint, token string, client *http.Client) error {
	if !isHexSize(id, 16) || !secureEndpoint(endpoint) || !isHexSize(token, 32) {
		return errAccess
	}
	req, e := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(endpoint, "/")+"/"+id, nil)
	if e != nil {
		return errAccess
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, e := client.Do(req)
	if e != nil {
		return errAccess
	}
	var proof struct{ ID, Status, Receipt string }
	if boundedReply(resp, &proof) != nil || proof.ID != id || !isHexSize(proof.Receipt, 32) || (proof.Status != "confirmed" && proof.Status != "rejected") {
		return errAccess
	}
	result, e := s.db.ExecContext(ctx, `UPDATE agentbound_approvals SET delivery=$2,finished_at=clock_timestamp(),receipt=$3,reconciled_at=now()
 WHERE id=$1 AND state='consumed' AND (delivery='uncertain' OR (delivery='dispatched' AND dispatched_at<now()-interval '2 minutes'))`, id, proof.Status, proof.Receipt)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 {
		return errAccess
	}
	return nil
}

var errPrecondition = errors.New("dispatch precondition failed")

func (c *connector) lease(ctx context.Context, bootstrap string) (string, int64, error) {
	if c.LeaseURL == "" {
		return bootstrap, 0, nil
	}
	request := map[string]string{"tenant": c.Tenant, "principal": c.Owner, "purpose": c.Purpose, "operation": c.Kind, "destination": c.URL, "revision": c.revision}
	b, _ := json.Marshal(request)
	req, e := http.NewRequestWithContext(ctx, "POST", c.LeaseURL, bytes.NewReader(b))
	if e != nil {
		return "", 0, errConnector
	}
	req.Header.Set("Authorization", "Bearer "+bootstrap)
	req.Header.Set("Content-Type", "application/json")
	r, e := c.client.Do(req)
	if e != nil {
		return "", 0, errConnector
	}
	var lease struct {
		Token    string
		Expires  int64
		Revision string
	}
	if boundedReply(r, &lease) != nil || lease.Revision != c.revision || lease.Expires <= time.Now().Unix() || lease.Expires > time.Now().Unix()+300 || len(lease.Token) < 16 || lease.Token == bootstrap || strings.ContainsAny(lease.Token, " \r\n\t") {
		return "", 0, errConnector
	}
	return lease.Token, lease.Expires, nil
}
