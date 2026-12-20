package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

type auditStore struct {
	cache *redisArtifacts
	db    *sql.DB
	key   []byte
}

type auditEvent struct {
	Facts            string `json:"facts_digest,omitempty"`
	protected        []byte
	CredentialExpiry int64  `json:"credential_expiry,omitempty"`
	Previous         string `json:"previous_decision,omitempty"`
	Generation       int64  `json:"generation,omitempty"`
	Parent           string `json:"parent_request,omitempty"`

	PolicyUS        int64  `json:"policy_us,omitempty"`
	Gate            string `json:"gate,omitempty"`
	SessionMatch    bool   `json:"session_match,omitempty"`
	Scoped          bool   `json:"scoped,omitempty"`
	Confidentiality string `json:"confidentiality,omitempty"`
	Integrity       string `json:"integrity,omitempty"`
	ReviewReason    string `json:"review_reason,omitempty"`
	Tenant          string `json:"tenant,omitempty"`
	Task            string `json:"task,omitempty"`

	RequestID      string   `json:"request_id"`
	At             string   `json:"at"`
	Stage          string   `json:"stage"`
	Operation      string   `json:"operation"`
	Resource       string   `json:"resource,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	Agent          string   `json:"agent,omitempty"`
	User           string   `json:"user,omitempty"`
	Session        string   `json:"session,omitempty"`
	RequestDigest  string   `json:"request_digest,omitempty"`
	PolicyRevision string   `json:"policy_revision,omitempty"`
	ToolRevision   string   `json:"tool_revision,omitempty"`
	Approval       string   `json:"approval,omitempty"`
	Inputs         []string `json:"inputs,omitempty"`
	Artifact       string   `json:"artifact,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	Decision       string   `json:"decision,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	Status         int      `json:"status,omitempty"`
}

type auditCheckpoint struct {
	Ledger   string `json:"ledger"`
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
}

func randomAuditID() (string, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	return hex.EncodeToString(id[:]), err
}

func openAudit(dsn string, key []byte) (*auditStore, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid audit database configuration")
	}
	db.SetMaxOpenConns(8)
	return &auditStore{db: db, key: key}, nil
}

func (s *auditStore) init(ctx context.Context) error {
	ledger, err := randomAuditID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(594135739)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS agentbound_facts(sequence bigint PRIMARY KEY, facts bytea NOT NULL); REVOKE ALL ON agentbound_facts FROM PUBLIC;`+quotaDDL+trustDDL+historyDDL+`CREATE TABLE IF NOT EXISTS agentbound_versions (revision text PRIMARY KEY, document bytea NOT NULL, archived_at timestamptz NOT NULL DEFAULT now());CREATE TABLE IF NOT EXISTS agentbound_audit_ledger (
		singleton boolean PRIMARY KEY CHECK (singleton), id text NOT NULL
	);
	CREATE TABLE IF NOT EXISTS agentbound_audit_events (
		sequence bigint PRIMARY KEY, request_id text NOT NULL, event bytea NOT NULL,
		previous_hash text NOT NULL, hash text NOT NULL
	);
	CREATE INDEX IF NOT EXISTS agentbound_audit_request ON agentbound_audit_events (request_id, sequence)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agentbound_audit_ledger VALUES (true, $1)
		ON CONFLICT (singleton) DO NOTHING`, ledger); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *auditStore) fingerprint(domain string, value []byte) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("agentbound-audit-v1/" + domain + "\x00"))
	mac.Write(value)
	return hex.EncodeToString(mac.Sum(nil))
}

func hashAuditEvent(ledger string, sequence int64, previous string, data []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "agentbound-audit-v1\n%s\n%d\n%s\n", ledger, sequence, previous)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *auditStore) append(ctx context.Context, e auditEvent) error {
	e.At = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var ledger string
	// Hold this row lock until commit so concurrent writers share one chain.
	if err := tx.QueryRowContext(ctx, `SELECT id FROM agentbound_audit_ledger WHERE singleton FOR UPDATE`).Scan(&ledger); err != nil {
		return err
	}
	var sequence int64
	var previous string
	err = tx.QueryRowContext(ctx, `SELECT sequence, hash FROM agentbound_audit_events ORDER BY sequence DESC LIMIT 1`).Scan(&sequence, &previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	sequence++
	if e.Facts != "" {
		if _, err = tx.ExecContext(ctx, "INSERT INTO agentbound_facts VALUES($1,$2)", sequence, e.protected); err != nil {
			return err
		}
	}
	hash := hashAuditEvent(ledger, sequence, previous, data)
	if _, err := tx.ExecContext(ctx, `INSERT INTO agentbound_audit_events
		(sequence, request_id, event, previous_hash, hash) VALUES ($1,$2,$3,$4,$5)`,
		sequence, e.RequestID, data, previous, hash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *auditStore) verify(ctx context.Context, anchor *auditCheckpoint) (auditCheckpoint, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return auditCheckpoint{}, err
	}
	defer tx.Rollback()
	var head auditCheckpoint
	if err := tx.QueryRowContext(ctx, `SELECT id FROM agentbound_audit_ledger WHERE singleton`).Scan(&head.Ledger); err != nil {
		return head, err
	}
	if anchor != nil && (anchor.Ledger != head.Ledger || anchor.Sequence < 0 ||
		(anchor.Sequence == 0 && anchor.Hash != "")) {
		return head, errors.New("checkpoint does not match ledger")
	}
	anchored := anchor == nil || anchor.Sequence == 0
	rows, err := tx.QueryContext(ctx, `SELECT sequence, request_id, event, previous_hash, hash,facts FROM agentbound_audit_events LEFT JOIN agentbound_facts USING(sequence) ORDER BY sequence`)
	if err != nil {
		return head, err
	}
	defer rows.Close()
	for rows.Next() {
		var sequence int64
		var requestID, previous, hash string
		var data, protected []byte
		if err := rows.Scan(&sequence, &requestID, &data, &previous, &hash, &protected); err != nil {
			return head, err
		}
		var event auditEvent
		if sequence != head.Sequence+1 || previous != head.Hash ||
			hash != hashAuditEvent(head.Ledger, sequence, previous, data) ||
			json.Unmarshal(data, &event) != nil || requestID != event.RequestID || !validFacts(event, protected) {
			return head, fmt.Errorf("audit chain mismatch at event %d", sequence)
		}
		head.Sequence, head.Hash = sequence, hash
		if anchor != nil && sequence == anchor.Sequence {
			if hash != anchor.Hash {
				return head, errors.New("checkpoint hash mismatch")
			}
			anchored = true
		}
	}
	if err := rows.Err(); err != nil {
		return head, err
	}
	if !anchored {
		return head, errors.New("checkpoint event missing from ledger")
	}
	return head, tx.Commit()
}

func (s *auditStore) trace(ctx context.Context, id string, out io.Writer) error {
	rows, err := s.db.QueryContext(ctx, `WITH RECURSIVE events AS (SELECT sequence,request_id,event,convert_from(event,'UTF8')::jsonb j FROM agentbound_audit_events),
 links AS (SELECT request_id id,unnest(ARRAY[request_id,j->>'parent_request',j->>'approval',j->>'previous_decision']) ref FROM events),
 related(id) AS (SELECT $1::text UNION SELECT b.id FROM related r JOIN links a ON a.id=r.id JOIN links b ON a.ref=b.ref)
 SELECT event FROM events WHERE request_id IN (SELECT id FROM related)
 OR (j->>'operation' IN ('publish','rollback') AND j->>'policy_revision' IN
 (SELECT j->>'policy_revision' FROM events JOIN related ON id=request_id))
 OR (j->>'operation'='tool_reapproval' AND (j->>'resource',j->>'tool_revision') IN
 (SELECT j->>'resource',j->>'tool_revision' FROM events JOIN related ON id=request_id WHERE j->>'operation'='tool_discovery'))
 ORDER BY sequence`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	enc := json.NewEncoder(out)
	found := false
	for rows.Next() {
		var data json.RawMessage
		if err := rows.Scan(&data); err != nil {
			return err
		}
		if err := enc.Encode(data); err != nil {
			return err
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found {
		return errors.New("request not found")
	}
	return nil
}

func auditDSN() string {
	if dsn := os.Getenv("AGENTBOUND_AUDIT_DATABASE_URL"); dsn != "" {
		return dsn
	}
	return os.Getenv("AGENTBOUND_APPROVAL_DATABASE_URL")
}

func runAuditCommand(args []string, out io.Writer) error {
	if len(args) == 0 || len(args) > 2 {
		return errors.New("usage: agentbound audit checkpoint [previous.json] | verify checkpoint.json | trace request-id")
	}
	s, err := openAudit(auditDSN(), nil)
	if err != nil {
		return err
	}
	defer s.db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	switch args[0] {
	case "archive":
		if len(args) != 2 {
			return errAccess
		}
		head, e := s.verify(ctx, nil)
		if e != nil {
			return e
		}
		if e = s.archive(ctx, args[1], head); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(head)
	case "trace":
		if len(args) != 2 || !isHexSize(args[1], 16) {
			return errors.New("trace requires a request ID")
		}
		return s.trace(ctx, args[1], out)
	case "checkpoint", "verify":
		var anchor *auditCheckpoint
		if len(args) == 2 {
			file, err := os.Open(args[1])
			if err != nil {
				return err
			}
			defer file.Close()
			data, err := io.ReadAll(io.LimitReader(file, 4097))
			if err != nil || len(data) > 4096 || json.Unmarshal(data, &anchor) != nil || anchor == nil {
				return errors.New("invalid checkpoint file")
			}
		}
		if args[0] == "verify" && anchor == nil {
			return errors.New("verify requires a trusted checkpoint file")
		}
		head, err := s.verify(ctx, anchor)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(head)
	default:
		return errors.New("unknown audit command")
	}
}
