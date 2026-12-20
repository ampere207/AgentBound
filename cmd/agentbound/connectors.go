package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Each alias is one fixed operation. No part of a URL, recipient, query,
// credential or version precondition comes from the proposal.
type connector struct {
	LeaseURL string `json:"credential_url,omitempty"`
	audit    *auditStore
	alias    string
	target
	PublicDigest string `json:"reviewed_public_sha256,omitempty"`
	Kind         string `json:"kind"`
	URL          string `json:"url"`
	Credential   string `json:"credential_file"`
	Recipient    string `json:"recipient,omitempty"`
	SHA          string `json:"head_sha,omitempty"`
	PerMinute    int    `json:"per_minute"`
	revision     string
	client       *http.Client
	mu           sync.Mutex
	start        time.Time
	used         int
}
type connectors map[string]*connector

var errConnector = errors.New("invalid or unavailable enterprise connector")

func loadConnectors(path string) (connectors, error) {
	if path == "" {
		return nil, nil
	}
	b, e := os.ReadFile(path)
	var all connectors
	if e != nil || len(b) > 1<<20 || strictDecode(b, &all) != nil || len(all) == 0 {
		return nil, errConnector
	}
	for key, c := range all {
		if c == nil || !strings.HasPrefix(key, "enterprise/") || !profileName.MatchString(strings.TrimPrefix(key, "enterprise/")) || !filepath.IsAbs(c.Credential) || c.PerMinute < 1 || c.PerMinute > 6000 {
			return nil, errConnector
		}
		u, e := url.Parse(c.URL)
		if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Path == "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
			return nil, errConnector
		}
		if c.PublicDigest != "" && (c.Kind != "document" || !isHexSize(c.PublicDigest, 32)) {
			return nil, errConnector
		}
		if (c.LeaseURL != "" && !secureEndpoint(c.LeaseURL)) || !c.normalize(u) {
			return nil, errConnector
		}
		switch c.Kind {
		case "github_issue", "record_delete", "cloud_change", "document", "mail_read", "github_read", "postgrest_view", "cloud_read":
		case "graph_send":
			if !strings.HasSuffix(u.Path, "/sendMail") {
				return nil, errConnector
			}
		case "github_merge":
			if !isHexSize(c.SHA, 20) || !strings.HasSuffix(u.Path, "/merge") {
				return nil, errConnector
			}
		default:
			return nil, errConnector
		}
		if c.Kind != "graph_send" && c.Recipient != "" || c.Kind != "github_merge" && c.SHA != "" {
			return nil, errConnector
		}
		normalized, _ := json.Marshal(c)
		digest := sha256.Sum256(normalized)
		c.revision = "enterprise-v1-" + hex.EncodeToString(digest[:])
		c.client = &http.Client{Timeout: 2500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: c.write(), MaxConnsPerHost: 8, MaxResponseHeaderBytes: 16384, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return all, nil
}

func (c *connector) labels() (confidentiality, integrity) {
	if c.Kind == "document" && c.PublicDigest != "" {
		return public, trusted
	}
	return confidential, untrusted
}

func (c *connector) write() bool {
	return c.Kind == "github_issue" || c.Kind == "record_delete" || c.Kind == "cloud_change" || c.Kind == "graph_send" || c.Kind == "github_merge"
}

func (c *connector) token() (string, error) {
	f, e := os.Open(c.Credential)
	if e != nil {
		return "", errConnector
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errConnector
	}
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	token := strings.TrimSpace(string(b))
	if e != nil || len(b) > 8192 || len(token) < 16 || strings.ContainsAny(token, " \t\r\n") {
		return "", errConnector
	}
	for _, key := range []string{"DELEGATION_KEY", "OBSERVER_TOKEN", "TOOL_ADMIN_TOKEN", "POLICY_ADMIN_TOKEN", "REVIEWER_TOKEN", "SINK_TOKEN", "MODEL_TOKEN", "CLIENT_SECRET", "MCP_HTTP_TOKEN"} {
		if strings.EqualFold(os.Getenv("AGENTBOUND_"+key), token) {
			return "", errConnector
		}
	}
	return token, nil
}

func (all connectors) ready(context.Context) error {
	for _, c := range all {
		if _, e := c.token(); e != nil {
			return errConnector
		}
	}
	return nil
}

func (c *connector) reserve(ctx context.Context) error {
	if c.audit != nil {
		return c.audit.reserve(ctx, c.alias, c.PerMinute)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Sub(c.start) >= time.Minute {
		c.start = now
		c.used = 0
	}
	if c.used >= c.PerMinute {
		return &flowDenial{429, "connector_rate_limit"}
	}
	c.used++
	return nil
}

func (c *connector) request(ctx context.Context, operation, text string) (string, error) {
	token, e := c.token()
	if e != nil {
		return "", errPrecondition
	}
	bootstrap := token
	token, expires, e := c.lease(ctx, bootstrap)
	if e != nil {
		return "", errPrecondition
	}
	if c.audit != nil {
		id, err := randomAuditID()
		if err != nil {
			return "", errPrecondition
		}
		if h := sessionHistory(ctx); h != nil {
			id = h.Root
		}
		ev := auditEvent{Tenant: c.Tenant, User: c.Owner, Task: c.Purpose, CredentialExpiry: expires, Operation: "credential_acquired", Stage: "credential", Decision: "allow", Resource: c.alias, RequestID: id, ToolRevision: c.revision, RequestDigest: c.audit.fingerprint("credential", []byte(token))}
		if c.audit.append(ctx, ev) != nil {
			return "", errPrecondition
		}
	}
	if !recheck(ctx) {
		return "", errAccess
	}
	method := http.MethodGet
	var body []byte
	switch c.Kind {
	case "github_issue":
		method = http.MethodPost
		body, _ = json.Marshal(map[string]string{"title": "Reviewed AgentBound issue", "body": text})
	case "record_delete":
		method = http.MethodDelete
	case "cloud_change":
		method = http.MethodPatch
		body, _ = json.Marshal(map[string]string{"environment": c.Environment, "resource": c.Record, "change": text})
	case "github_merge":
		method = http.MethodPut
		body, _ = json.Marshal(map[string]string{"sha": c.SHA, "target_branch": c.Branch, "target_revision": c.Revision})
	case "graph_send":
		method = http.MethodPost
		recipients := []any{}
		for _, addr := range c.Recipients {
			recipients = append(recipients, map[string]any{"emailAddress": map[string]string{"address": addr}})
		}
		body, _ = json.Marshal(map[string]any{"message": map[string]any{"subject": "Reviewed AgentBound delivery", "body": map[string]string{"contentType": "Text", "content": text}, "toRecipients": recipients}})
	}
	if c.write() && !isHexSize(operation, 16) {
		return "", errPrecondition
	}
	req, e := http.NewRequestWithContext(ctx, method, c.URL, bytes.NewReader(body))
	if e != nil {
		return "", errPrecondition
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if c.Contract == "conditional-v1" {
		req.Header.Set("If-Match", `"`+c.Revision+`"`)
	}
	req.Header.Set("X-AgentBound-Tenant", c.Tenant)
	req.Header.Set("X-AgentBound-Owner", c.Owner)
	req.Header.Set("X-AgentBound-Purpose", c.Purpose)
	if c.write() {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", operation)
		// Suppress implicit transport retries on ambiguous writes.
		req.GetBody = nil
	}
	if !recheck(ctx) || expires != 0 && expires <= time.Now().Unix() {
		return "", errPrecondition
	}
	res, e := c.client.Do(req)
	if e != nil {
		return "", errConnector
	}
	defer res.Body.Close()
	if c.Contract == "conditional-v1" && res.StatusCode == http.StatusPreconditionFailed {
		return "", errPrecondition
	}
	if c.Kind == "graph_send" && res.StatusCode == 202 {
		return "", nil
	}
	if c.Kind == "github_issue" && res.StatusCode == 201 || (c.Kind == "cloud_change" || c.Kind == "record_delete") && res.StatusCode == 204 {
		return "", nil
	}
	if c.Kind == "cloud_change" || c.Kind == "record_delete" || c.Kind == "github_issue" || res.StatusCode != 200 {
		return "", errConnector
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 32769))
	if e != nil || len(raw) > 32768 || len(raw) == 0 || !utf8.Valid(raw) || bytes.Contains(raw, []byte(bootstrap)) || bytes.Contains(raw, []byte(token)) {
		return "", errConnector
	}
	if c.Kind == "graph_send" {
		return "", errConnector
	}
	if c.Kind == "github_merge" {
		var result struct {
			Merged bool `json:"merged"`
		}
		if json.Unmarshal(raw, &result) != nil || !result.Merged {
			return "", errConnector
		}
		return "", nil
	}
	return string(raw), nil
}

func (c *connector) read(ctx context.Context, f *flowRuntime, d delegation, key string) (json.RawMessage, error) {
	if c.write() || !c.matches(d) {
		return nil, errFlowInput
	}
	if e := c.reserve(ctx); e != nil {
		return nil, e
	}
	text, e := c.request(ctx, "", "")
	if e != nil {
		return nil, e
	}
	if c.PublicDigest != "" {
		sum := sha256.Sum256([]byte(text))
		if !strings.EqualFold(hex.EncodeToString(sum[:]), c.PublicDigest) {
			return nil, &flowDenial{409, "document_revision_changed"}
		}
	}
	level, trust := c.labels()
	return f.store(ctx, ownerOf(d), time.Now(), d.ExpiresAt, flowData{text: text, secrecy: level, integrity: trust, revision: c.revision, provenance: []string{key}})
}
