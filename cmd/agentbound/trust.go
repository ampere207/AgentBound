package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
)

const trustDDL = `
CREATE TABLE IF NOT EXISTS agentbound_tools (
 alias text PRIMARY KEY, identity text NOT NULL, approved text NOT NULL, observed text NOT NULL,
 quarantined boolean NOT NULL, revision bigint NOT NULL);
CREATE TABLE IF NOT EXISTS agentbound_tool_history(
 alias text NOT NULL, revision bigint NOT NULL, identity text NOT NULL, pin text NOT NULL, definition bytea,
 actor text NOT NULL, quarantined boolean NOT NULL, at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(alias,revision));`

func (s *mcpServer) identity() string { return digestOf(s) }
func (a *auditStore) observeDefinition(ctx context.Context, alias string, s *mcpServer, name string, raw json.RawMessage, actor string) error {
	pin, _, e := toolDefinition(raw, name)
	if e == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		value, err := readJSONValue(decoder)
		if err != nil {
			return errCatalog
		}
		raw, err = json.Marshal(value)
		if err != nil {
			return errCatalog
		}
	} else {
		raw = nil
	}
	if e != nil {
		pin = ""
	}
	tx, e := a.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", alias); e != nil {
		return e
	}
	var identity, approved, observed string
	var quarantined bool
	var rev int64
	e = tx.QueryRowContext(ctx, "SELECT identity,approved,observed,quarantined,revision FROM agentbound_tools WHERE alias=$1 FOR UPDATE", alias).Scan(&identity, &approved, &observed, &quarantined, &rev)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	current := s.identity()
	if rev == 0 {
		approved = s.Pins[name]
		identity = current
	}
	mismatch := pin == "" || pin != s.Pins[name]
	blocked := mismatch || quarantined || identity != current || approved != pin
	if actor != "" {
		if mismatch || !quarantined {
			return errCatalog
		}
		approved, identity, blocked = pin, current, false
	}
	if rev == 0 || observed != pin || blocked != quarantined || actor != "" {
		rev++
		_, e = tx.ExecContext(ctx, `INSERT INTO agentbound_tools VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(alias) DO UPDATE SET identity=$2,approved=$3,observed=$4,quarantined=$5,revision=$6`, alias, identity, approved, pin, blocked, rev)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO agentbound_tool_history(alias,revision,identity,pin,definition,actor,quarantined) VALUES($1,$2,$3,$4,$5,$6,$7)", alias, rev, current, pin, []byte(raw), actor, blocked)
		if e != nil {
			return e
		}
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	id, err := randomAuditID()
	if err != nil {
		return err
	}
	if v := facts(ctx); v != nil {
		id = v.RequestID
	}
	ev := auditEvent{RequestID: id, Operation: "tool_discovery", Resource: alias, ToolRevision: pin, Stage: "discovery", Decision: "allow", User: actor}
	if blocked {
		ev.Decision = "deny"
		ev.Reason = "tool_quarantined"
	}
	if actor != "" {
		ev.Operation = "tool_reapproval"
	}
	if err = a.append(ctx, ev); err != nil {
		return err
	}
	if blocked {
		return errToolQuarantined
	}
	return nil
}

func (s *mcpServer) worker(ctx context.Context) (*exec.Cmd, *os.File, error) {
	file, e := os.Open(s.Command[0])
	if e != nil {
		return nil, nil, errCatalog
	}
	hash := sha256.New()
	_, e = io.Copy(hash, file)
	if e != nil || hex.EncodeToString(hash.Sum(nil)) != s.Executable {
		file.Close()
		return nil, nil, errCatalog
	}
	args := []string{"--cpu=3", "--nofile=64", "--nproc=1024", "--as=2147483648", "--fsize=1048576", "--", "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--ro-bind", "/proc/self/fd/3", "/worker", "--dev", "/dev"}
	libc, loader := "/lib/aarch64-linux-gnu/libc.so.6", "/lib/ld-linux-aarch64.so.1"
	if runtime.GOARCH == "amd64" {
		libc, loader = "/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2"
	}
	args = append(args, "--ro-bind-try", libc, libc, "--ro-bind-try", loader, loader, "--remount-ro", "/", "--", "/worker")
	cmd := exec.CommandContext(ctx, "/usr/bin/prlimit", append(args, s.Command[1:]...)...)
	cmd.ExtraFiles = []*os.File{file}
	return cmd, file, nil
}
func (s *mcpServer) isWrite(tool string) bool { return slices.Contains(s.Writes, tool) }

// Compare each observation with the most recent reviewed definition. Only
// field names and digests leave the registry, never untrusted descriptions.
func (a *auditStore) definitionHistory(ctx context.Context, alias string) (any, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT h.revision,h.identity,h.pin,h.definition,h.actor,h.quarantined,h.at,
 (SELECT definition FROM agentbound_tool_history p WHERE p.alias=h.alias AND p.revision<h.revision AND NOT p.quarantined ORDER BY revision DESC LIMIT 1)
 FROM agentbound_tool_history h WHERE alias=$1 ORDER BY revision DESC LIMIT 100`, alias)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var revision int64
		var identity, pin, actor, at string
		var now, prior []byte
		var blocked bool
		if err = rows.Scan(&revision, &identity, &pin, &now, &actor, &blocked, &at, &prior); err != nil {
			return nil, err
		}
		fields := func(raw []byte) map[string]any {
			var m map[string]any
			if json.Unmarshal(raw, &m) != nil {
				return nil
			}
			return m
		}
		before, after := fields(prior), fields(now)
		diff := map[string][]string{}
		for _, m := range []map[string]any{before, after} {
			for key := range m {
				l, ok := before[key]
				r, found := after[key]
				if ok != found || digestOf(l) != digestOf(r) {
					diff[key] = []string{digestOf(l), digestOf(r)}
				}
			}
		}
		out = append(out, map[string]any{"revision": revision, "identity": identity, "pin": pin, "actor": actor, "at": at, "quarantined": blocked, "changed": diff})
	}
	return out, rows.Err()
}
