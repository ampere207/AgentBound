package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

type eventPage struct {
	Events []json.RawMessage `json:"events"`
	Cursor int64             `json:"cursor"`
	Ledger string            `json:"ledger"`
	More   bool              `json:"more"`
}

func (o *operations) page(ctx context.Context, r *http.Request, after int64) (eventPage, error) {
	q := r.URL.Query()
	page := eventPage{Events: []json.RawMessage{}, Cursor: after}
	var head int64
	err := o.audit.db.QueryRowContext(ctx, "SELECT id,COALESCE((SELECT max(sequence) FROM agentbound_audit_events),0) FROM agentbound_audit_ledger").Scan(&page.Ledger, &head)
	if err != nil || after > head || after < 0 || len(q.Get("q")) > 128 || len(q.Get("decision")) > 32 || q.Get("ledger") != "" && q.Get("ledger") != page.Ledger {
		return page, errAccess
	}
	where := "sequence>$1 AND sequence<=$2"
	order := "ASC"
	if r.URL.Path == "/v1/ops/search" {
		where = "($1::bigint=0 OR sequence<$1) AND sequence<=$2"
		order = "DESC"
	}
	rows, err := o.audit.db.QueryContext(ctx, `SELECT sequence,event FROM agentbound_audit_events WHERE `+where+`
 AND ($3='' OR strpos(lower(convert_from(event,'UTF8')),lower($3))>0)
 AND ($4='' OR convert_from(event,'UTF8')::jsonb->>'decision'=$4) ORDER BY sequence `+order+" LIMIT 51", after, head, q.Get("q"), q.Get("decision"))
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Events) == 50 {
			page.More = true
			break
		}
		var b []byte
		if err = rows.Scan(&page.Cursor, &b); err != nil || !json.Valid(b) {
			return page, errAccess
		}
		page.Events = append(page.Events, b)
	}
	if order == "ASC" && !page.More {
		page.Cursor = head
	}
	return page, rows.Err()
}

// Short streams force periodic reauthentication and release idle connections.
func (o *operations) stream(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	cursor, e := parseCursor(r)
	if e != nil {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	for i := 0; i < 5; i++ {
		page, e := o.page(ctx, r, cursor)
		if e != nil {
			if i == 0 {
				w.WriteHeader(503)
			}
			return
		}
		if json.NewEncoder(w).Encode(page) != nil || http.NewResponseController(w).Flush() != nil {
			return
		}
		cursor = page.Cursor
		if page.More {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(750 * time.Millisecond):
		}
	}
}
func parseCursor(r *http.Request) (int64, error) {
	s := r.URL.Query().Get("cursor")
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

func (o *operations) details(ctx context.Context, id string) (any, error) {
	if !isHexSize(id, 16) {
		return nil, errAccess
	}
	var b, raw []byte
	var event auditEvent
	var v evidence
	err := o.audit.db.QueryRowContext(ctx, `SELECT event,facts FROM agentbound_audit_events JOIN agentbound_facts USING(sequence) WHERE request_id=$1 ORDER BY sequence DESC LIMIT 1`, id).Scan(&b, &raw)
	if err != nil || json.Unmarshal(b, &event) != nil || !validFacts(event, raw) || json.Unmarshal(raw, &v) != nil {
		return nil, errAccess
	}
	risk := "standard"
	if event.Gate == "require_approval" {
		risk = "high"
	}
	out := map[string]any{"event": event, "risk": risk, "flow_checks": v.Checks, "policy": v.Revision, "gate": event.Gate, "attested": v.Claims.Attested}
	if v.Access != nil {
		roles := []string{}
		for _, binding := range v.Access.Bindings {
			if binding.Agent != event.Agent || binding.User != event.User || binding.Tenant != event.Tenant {
				continue
			}
			for _, role := range binding.Roles {
				for _, rule := range v.Access.Roles[role] {
					if rule.Task == event.Task && rule.Tool == event.Operation && rule.Resource == v.Request.Arguments.Resource {
						roles = append(roles, role+"/"+rule.Effect)
					}
				}
			}
		}
		out["applicable_rules"] = roles
	}
	if event.Approval != "" && o.approvals != nil {
		var operation string
		if err = o.audit.db.QueryRowContext(ctx, `SELECT convert_from(facts,'UTF8')::jsonb->>'OperationID' FROM agentbound_facts JOIN agentbound_audit_events USING(sequence) WHERE convert_from(event,'UTF8')::jsonb->>'approval'=$1 AND coalesce(convert_from(facts,'UTF8')::jsonb->>'OperationID','')<>'' LIMIT 1`, event.Approval).Scan(&operation); err == nil && o.audit.fingerprint("approval", []byte(operation)) == event.Approval {
			var history []byte
			var outcome string
			if err = o.approvals.store.db.QueryRowContext(ctx, `SELECT outcome,(SELECT json_agg(json_build_object('actor',actor,'at',at,'state',state,'reason',reason) ORDER BY at) FROM agentbound_review_history WHERE approval=$1) FROM agentbound_operations WHERE id=$1`, operation).Scan(&outcome, &history); err != nil {
				return nil, err
			}
			out["review_history"] = json.RawMessage(history)
			out["delivery"] = outcome
		} else {
			out["delivery"] = "unverifiable"
		}
	}
	return out, nil
}
