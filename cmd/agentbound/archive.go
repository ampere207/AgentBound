package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
)

type archivedRow struct {
	Sequence       int64
	Event, Facts   []byte
	Previous, Hash string
}

func (s *auditStore) archive(ctx context.Context, path string, head auditCheckpoint) error {
	if head.Sequence < 1 {
		return errors.New("empty ledger")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	rows, err := s.db.QueryContext(ctx, `SELECT sequence,event,facts,previous_hash,hash FROM agentbound_audit_events LEFT JOIN agentbound_facts USING(sequence) WHERE sequence<=$1 ORDER BY sequence`, head.Sequence)
	if err != nil {
		return err
	}
	defer rows.Close()
	enc := json.NewEncoder(f)
	for rows.Next() {
		var r archivedRow
		if err = rows.Scan(&r.Sequence, &r.Event, &r.Facts, &r.Previous, &r.Hash); err != nil {
			return err
		}
		if err = enc.Encode(r); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	_, _, err = readArchive(path, head, "")
	return err
}

func readArchive(path string, anchor auditCheckpoint, id string) (auditEvent, *evidence, error) {
	var event auditEvent
	var v *evidence
	invalid := errors.New("unverified evidence archive")
	f, err := os.Open(path)
	if err != nil {
		return event, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return event, nil, invalid
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 8<<20)
	var seq int64
	prev := ""
	for scanner.Scan() {
		seq++
		var row archivedRow
		var e auditEvent
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Sequence != seq || row.Previous != prev || row.Hash != hashAuditEvent(anchor.Ledger, seq, prev, row.Event) || json.Unmarshal(row.Event, &e) != nil || !validFacts(e, row.Facts) {
			return event, nil, invalid
		}
		if id != "" && e.RequestID == id && e.Stage == "outcome" {
			if event.RequestID != "" {
				return event, nil, invalid
			}
			event = e
			if row.Facts != nil && json.Unmarshal(row.Facts, &v) != nil {
				return event, nil, invalid
			}
		}
		prev = row.Hash
	}
	if scanner.Err() != nil || seq < 1 || seq != anchor.Sequence || prev != anchor.Hash {
		return event, nil, invalid
	}
	return event, v, nil
}

func offline(args []string, out io.Writer) error {
	if len(args) != 3 || !isHexSize(args[2], 16) {
		return errors.New("usage: agentbound replay archive.jsonl checkpoint.json request-id")
	}
	var head auditCheckpoint
	raw, err := os.ReadFile(args[1])
	if err != nil || strictDecode(raw, &head) != nil {
		return errAccess
	}
	event, v, err := readArchive(args[0], head, args[2])
	if err != nil {
		_ = json.NewEncoder(out).Encode(unknown("archive verification failed"))
		return err
	}
	return json.NewEncoder(out).Encode(reconstruct(context.Background(), event, v))
}
