package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type operations struct {
	audit     *auditStore
	approvals *approvalService
	proxy     *mcpProxy
	rules     policy
	lock      sync.Mutex
}

func registerOps(m *http.ServeMux, a *auditStore, s *approvalService, p *mcpProxy, rules policy) error {
	o := &operations{audit: a, approvals: s, proxy: p, rules: rules}
	roles := map[string]string{"observer": os.Getenv("AGENTBOUND_OBSERVER_TOKEN"), "tools": os.Getenv("AGENTBOUND_TOOL_ADMIN_TOKEN"), "policy": os.Getenv("AGENTBOUND_POLICY_ADMIN_TOKEN")}
	seen := map[string]bool{}
	for _, name := range []string{"DELEGATION_KEY", "REVIEWER_TOKEN", "SINK_TOKEN", "MCP_HTTP_TOKEN", "CLIENT_SECRET", "MODEL_TOKEN"} {
		seen[strings.ToLower(os.Getenv("AGENTBOUND_"+name))] = true
	}
	if p != nil {
		for _, server := range p.Servers {
			seen[strings.ToLower(os.Getenv(server.TokenEnv))] = true
		}
	}
	for role, t := range roles {
		if t == "" {
			delete(roles, role)
			continue
		}
		if role == "tools" && !profileName.MatchString(os.Getenv("AGENTBOUND_TOOL_ADMIN_NAME")) {
			return errAccess
		}
		if !isHexSize(t, 32) || seen[strings.ToLower(t)] || a == nil || role == "policy" && rules.accessPath == "" {
			return errors.New("operator roles require audit, distinct credentials and a configured policy for policy administration")
		}
		seen[strings.ToLower(t)] = true
	}
	if s != nil && a != nil && s.reviewer != "" {
		roles["reviewer"] = s.reviewer
	}
	if len(roles) > 0 || (s != nil && a != nil) {
		m.HandleFunc("/v1/ops/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if s != nil && s.reviewFile != "" && a != nil {
				if _, ok := s.who(r); ok {
					result, err := o.run(ctx, w, r, "reviewer")
					if err != nil || result == nil {
						w.WriteHeader(403)
						return
					}
					json.NewEncoder(w).Encode(result)
					return
				}
			}
			for role, token := range roles {
				if matchesBearer(r, token) {
					if role == "observer" && r.Method == "GET" && r.URL.Path == "/v1/ops/stream" {
						o.stream(ctx, w, r)
						return
					}
					result, err := o.run(ctx, w, r, role)
					if err != nil {
						w.WriteHeader(503)
						return
					}
					if result == nil {
						w.WriteHeader(403)
						return
					}
					json.NewEncoder(w).Encode(result)
					return
				}
			}
			w.WriteHeader(401)
		})
	}
	if dir := os.Getenv("AGENTBOUND_DASHBOARD_DIR"); dir != "" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		if _, err = root.Stat("index.html"); err != nil {
			return err
		}
		files := http.FileServerFS(root.FS())
		m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if (r.Method != "GET" && r.Method != "HEAD") || r.URL.Path != "/" && !strings.HasPrefix(r.URL.Path, "/_next/static/") {
				http.NotFound(w, r)
				return
			}
			if r.URL.Path != "/" {
				info, e := root.Stat(strings.TrimPrefix(r.URL.Path, "/"))
				if e != nil || !info.Mode().IsRegular() {
					http.NotFound(w, r)
					return
				}
			}
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			files.ServeHTTP(w, r)
		})
	}
	return nil
}

func (o *operations) run(ctx context.Context, w http.ResponseWriter, r *http.Request, role string) (any, error) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/ops/")
	out := map[string]any{"role": role, "at": time.Now().UTC()}
	if role == "observer" && r.Method == "GET" && path == "search" {
		cursor, err := parseCursor(r)
		if err != nil {
			return nil, err
		}
		return o.page(ctx, r, cursor)
	}
	if r.Method == "GET" && path == "snapshot" {
		switch role {
		case "observer":
			return out, o.overview(ctx, out, r.URL.Query().Get("period"))
		case "reviewer":
			rows, e := o.approvals.store.db.QueryContext(ctx, `SELECT id,digest,request,CASE WHEN expires_at<=now() AND state IN ('approved','pending') THEN 'expired' ELSE state END,expires_at FROM agentbound_approvals ORDER BY (expires_at>now() AND state IN ('pending','approved')) DESC,expires_at DESC LIMIT 200`)
			if e != nil {
				return nil, e
			}
			defer rows.Close()
			actor, valid := o.approvals.who(r)
			if !valid {
				return nil, errAccess
			}
			queue := []approvalRecord{}
			for rows.Next() {
				var a approvalRecord
				if e = rows.Scan(&a.ID, &a.Digest, &a.Request, &a.State, &a.ExpiresAt); e != nil {
					return nil, e
				}
				if actor.permits(a.Request) {
					queue = append(queue, a)
				}
			}
			out["queue"] = queue
			return out, rows.Err()
		case "tools":
			tools := []map[string]any{}
			if o.proxy != nil {
				for id, s := range o.proxy.Servers {
					for name, pin := range s.Pins {
						key := id + "__" + name
						b, e := os.ReadFile(filepath.Join(o.proxy.State, key+".quarantine"))
						changed := strings.TrimSpace(string(b))
						if !isHexSize(changed, 32) {
							changed = ""
						}
						quarantined := !os.IsNotExist(e)
						if o.proxy.audit != nil {
							var active bool
							var observed string
							e = o.audit.db.QueryRowContext(ctx, "SELECT quarantined,observed FROM agentbound_tools WHERE alias=$1", key).Scan(&active, &observed)
							if e == nil {
								changed, quarantined = observed, active || quarantined
							} else if !errors.Is(e, sql.ErrNoRows) {
								return nil, e
							}
						}
						tools = append(tools, map[string]any{"name": key, "server": s.Name, "pin": pin, "observed": changed, "quarantined": quarantined})
					}
				}
			}
			out["tools"] = tools
		case "policy":
			policy, e := readAccess(o.rules.accessPath)
			if e != nil {
				return nil, e
			}
			out["revision"] = policy.revision
		}
		return out, nil
	}
	if r.Method != "POST" {
		return nil, nil
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if e != nil {
		return nil, e
	}
	if role == "tools" && path == "history" {
		if server, _ := o.proxy.resolve(string(b)); server == nil {
			return nil, errAccess
		}
		return o.audit.definitionHistory(ctx, string(b))
	}
	if role == "observer" {
		switch path {
		case "details":
			return o.details(ctx, string(b))
		case "verify":
			var anchor *auditCheckpoint
			if len(b) > 0 && (strictDecode(b, &anchor) != nil || anchor == nil || anchor.Sequence < 1) {
				return nil, nil
			}
			return o.audit.verify(ctx, anchor)
		case "replay":
			if !isHexSize(string(b), 16) {
				return nil, nil
			}
			var raw []byte
			if e = o.audit.db.QueryRowContext(ctx, "SELECT event FROM agentbound_audit_events WHERE request_id=$1 ORDER BY sequence DESC LIMIT 1", string(b)).Scan(&raw); e != nil {
				return nil, e
			}
			var event auditEvent
			if e = json.Unmarshal(raw, &event); e != nil {
				return nil, e
			}
			return o.replay(ctx, event)
		}
	}
	if !(role == "tools" && path == "reapprove" || role == "policy" && (path == "publish" || path == "rollback")) {
		return nil, nil
	}
	o.lock.Lock()
	defer o.lock.Unlock()
	a, e := startAudit(o.audit, w, path)
	if e != nil {
		return nil, e
	}
	a.event.User = role + "_admin"
	if role == "tools" {
		a.event.User = os.Getenv("AGENTBOUND_TOOL_ADMIN_NAME")
		if !profileName.MatchString(a.event.User) {
			return nil, errAccess
		}
	}
	pin := r.Header.Get("If-Match")
	if role == "policy" && path == "rollback" {
		if len(b) > 128 {
			return nil, errAccess
		}
		if e = o.audit.db.QueryRowContext(ctx, "SELECT document FROM agentbound_versions WHERE revision=$1", string(b)).Scan(&b); e != nil {
			return nil, e
		}
	}
	if role == "tools" {
		id, name, ok := strings.Cut(string(b), "__")
		if !ok || o.proxy == nil || o.proxy.Servers[id] == nil || !isHexSize(pin, 32) || o.proxy.Servers[id].Pins[name] != pin {
			return nil, nil
		}
		a.event.Resource = string(b)
		a.event.ToolRevision = pin
	} else {
		current, e := readAccess(o.rules.accessPath)
		if e != nil || current.revision != pin {
			return nil, errAccess
		}
		a.event.ToolRevision = pin
	}
	if !a.record(ctx, "attempt", 0, decision{Decision: "review"}) {
		return nil, errAccess
	}
	d := decision{Decision: "allow", Reason: path}
	if role == "tools" {
		e = o.proxy.reapprove(context.WithValue(ctx, replayKey{}, &evidence{RequestID: a.event.RequestID}), string(b), pin)
	} else {
		d.PolicyRevision, e = o.publish(b)
	}
	status := 200
	if e != nil {
		status = 503
		d.Decision = "deny"
		d.Reason = "change_failed"
	}
	if !a.record(ctx, "outcome", status, d) {
		return nil, errAccess
	}
	return d, e
}

func (o *operations) publish(b []byte) (string, error) {
	path := o.rules.accessPath
	f, e := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return "", errAccess
	}
	next, e := readAccess(f.Name())
	if e != nil {
		return "", e
	}
	if o.audit != nil {
		old, e := os.ReadFile(path)
		if e != nil {
			return "", e
		}
		for _, raw := range [][]byte{old, b} {
			hash := sha256.Sum256(raw)
			rev := policyRevision + "-" + hex.EncodeToString(hash[:])
			if _, e = o.audit.db.Exec("INSERT INTO agentbound_versions(revision,document) VALUES($1,$2) ON CONFLICT DO NOTHING", rev, raw); e != nil {
				return "", e
			}
		}
	}
	return next.revision, os.Rename(f.Name(), path)
}

func (o *operations) replay(ctx context.Context, e auditEvent) (any, error) {
	if _, err := o.audit.verify(ctx, nil); err != nil {
		return unknown("ledger verification failed"), nil
	}
	var raw []byte
	var v evidence
	err := o.audit.db.QueryRowContext(ctx, `SELECT facts FROM agentbound_facts JOIN agentbound_audit_events USING(sequence) WHERE request_id=$1 ORDER BY sequence DESC LIMIT 1`, e.RequestID).Scan(&raw)
	if err != nil || !validFacts(e, raw) || json.Unmarshal(raw, &v) != nil {
		return unknown("missing protected facts"), nil
	}
	return reconstruct(ctx, e, &v), nil
}

func (o *operations) overview(ctx context.Context, out map[string]any, period string) error {
	hours := 24
	if period == "7d" {
		hours = 168
	}
	rows, e := o.audit.db.QueryContext(ctx, `WITH events AS (SELECT convert_from(event,'UTF8')::jsonb j FROM agentbound_audit_events),
 filtered AS (SELECT j, (j->>'at')::timestamptz t FROM events WHERE j->>'stage'='outcome' AND j->>'operation' NOT IN ('approval_review','publish','reapprove') AND (j->>'at')::timestamptz>now()-$1::int*interval '1 hour')
 SELECT coalesce(to_char(date_trunc('day',t AT TIME ZONE 'UTC'),'YYYY-MM-DD'),'total'),count(distinct j->>'agent'),count(*),count(*) filter(where j->>'decision'='deny'),coalesce(percentile_disc(.5) within group(order by (j->>'policy_us')::bigint),0),coalesce(percentile_disc(.95) within group(order by (j->>'policy_us')::bigint),0) FROM filtered GROUP BY GROUPING SETS ((date_trunc('day',t AT TIME ZONE 'UTC')),()) ORDER BY 1`, hours)
	if e != nil {
		return e
	}
	defer rows.Close()
	trend := []map[string]any{}
	for rows.Next() {
		var day string
		var agents, calls, blocked, median, tail int64
		if e = rows.Scan(&day, &agents, &calls, &blocked, &median, &tail); e != nil {
			return e
		}
		trend = append(trend, map[string]any{"day": day, "agents": agents, "calls": calls, "denied": blocked, "p50": median, "p95": tail})
	}
	if e = rows.Err(); e != nil {
		return e
	}
	out["trend"] = trend
	if o.approvals != nil {
		var n int
		if e = o.approvals.store.db.QueryRowContext(ctx, "SELECT count(*) FROM agentbound_approvals WHERE state='pending' AND expires_at>now()").Scan(&n); e != nil {
			return e
		}
		out["pending"] = n
	}
	events, e := o.audit.db.QueryContext(ctx, "SELECT sequence,event,(SELECT id FROM agentbound_audit_ledger) FROM agentbound_audit_events ORDER BY sequence DESC LIMIT 200")
	if e != nil {
		return e
	}
	defer events.Close()
	recent := []auditEvent{}
	for events.Next() {
		var b []byte
		var a auditEvent
		var seq int64
		var ledger string
		if events.Scan(&seq, &b, &ledger) != nil || json.Unmarshal(b, &a) != nil {
			return errAccess
		}
		if len(recent) == 0 {
			out["cursor"] = seq
			out["ledger"] = ledger
		}
		recent = append(recent, a)
	}
	out["events"] = recent
	return events.Err()
}
