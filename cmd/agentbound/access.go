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
	"reflect"
	"slices"
	"strings"
	"time"
)

// OAuth mode delegates token validation to one configured authorization
// server. Never fall back to locally signed grants if introspection fails.
type introspector struct {
	endpoint, id, secret string
	client               *http.Client
}

func configureIntrospection() (*introspector, error) {
	endpoint, id, secret := os.Getenv("AGENTBOUND_INTROSPECTION_URL"), os.Getenv("AGENTBOUND_CLIENT_ID"), os.Getenv("AGENTBOUND_CLIENT_SECRET")
	if endpoint == "" && id == "" && secret == "" {
		return nil, nil
	}
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || id == "" || secret == "" {
		return nil, errors.New("invalid introspection configuration")
	}
	return &introspector{endpoint, id, secret, &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (i *introspector) verify(ctx context.Context, token string) (delegation, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, e := http.NewRequestWithContext(ctx, "POST", i.endpoint, strings.NewReader(form.Encode()))
	if e != nil {
		return delegation{}, errDelegation
	}
	req.SetBasicAuth(url.QueryEscape(i.id), url.QueryEscape(i.secret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, e := i.client.Do(req)
	if e != nil {
		return delegation{}, errDelegation
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return delegation{}, errDelegation
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 32769))
	var grant struct {
		delegation
		Active bool `json:"active"`
	}
	if e != nil || len(raw) > 32768 || decodeClaims(raw, &grant) != nil || !grant.Active {
		return delegation{}, errDelegation
	}
	return grant.delegation, nil
}

func decodeClaims(raw []byte, v any) error {
	if _, e := readJSONValue(json.NewDecoder(bytes.NewReader(raw))); e != nil {
		return e
	}
	return json.Unmarshal(raw, v)
}

type binding struct {
	Agent  string   `json:"agent"`
	User   string   `json:"user"`
	Tenant string   `json:"tenant"`
	Roles  []string `json:"roles"`
}
type permission struct {
	capability
	Effect string `json:"effect"`
	Task   string `json:"task"`
	// Allowed values for every supplied MCP argument. Nested values match as a unit.
	Arguments map[string][]any `json:"arguments,omitempty"`
}
type accessPolicy struct {
	Version   int                     `json:"version,omitempty"`
	Grants    map[string]delegation   `json:"grants,omitempty"`
	Disabled  []string                `json:"disabled_agents,omitempty"`
	Transfers map[string]transferRule `json:"transfers,omitempty"`
	Bindings  []binding               `json:"bindings"`
	Roles     map[string][]permission `json:"roles"`
	Revoked   []string                `json:"revoked_tokens"`
	Sessions  []string                `json:"revoked_sessions"`
	revision  string
}

var errAccess = errors.New("invalid access policy")

func readAccess(path string) (*accessPolicy, error) {
	if path == "" {
		return nil, nil
	}
	b, e := os.ReadFile(path)
	var a accessPolicy
	if e != nil || len(b) > 1<<20 || strictDecode(b, &a) != nil || (a.Version != 0 && a.Version != 1) || len(a.Bindings) == 0 || len(a.Roles) == 0 {
		return nil, errAccess
	}
	for name, t := range a.Transfers {
		if !profileName.MatchString(name) || !t.valid() {
			return nil, errAccess
		}
	}
	for _, bind := range a.Bindings {
		if bind.Tenant == "" || bind.User == "" || bind.Agent == "" || len(bind.Roles) == 0 {
			return nil, errAccess
		}
		for _, role := range bind.Roles {
			if len(a.Roles[role]) == 0 {
				return nil, errAccess
			}
		}
	}
	for _, permissions := range a.Roles {
		for _, r := range permissions {
			if r.Task == "" || r.Resource == "" || r.Tool == "" || (r.Effect != "allow" && r.Effect != "deny") || (len(r.Arguments) > 0 && r.Tool != "mcp_call") {
				return nil, errAccess
			}
		}
	}
	hash := sha256.Sum256(b)
	a.revision = policyRevision + "-" + hex.EncodeToString(hash[:])
	return &a, nil
}

func (a *accessPolicy) active(c delegation) bool {
	return !slices.Contains(a.Disabled, c.Agent) && c.ID != "" && c.Tenant != "" && c.Task != "" && !slices.Contains(a.Revoked, c.ID) && !slices.Contains(a.Sessions, c.Session)
}
func (a *accessPolicy) permits(c delegation, p proposal, discovery bool) bool {
	if !a.active(c) {
		return false
	}
	allow := false
	for _, b := range a.Bindings {
		if b.Agent != c.Agent || b.User != c.User || b.Tenant != c.Tenant {
			continue
		}
		for _, role := range b.Roles {
			for _, r := range a.Roles[role] {
				if r.Task != c.Task || r.Tool != p.Tool || r.Resource != p.Arguments.Resource {
					continue
				}
				if r.Effect == "deny" {
					return false
				}
				if discovery || r.match(p.Arguments.Params) {
					allow = true
				}
			}
		}
	}
	return allow
}

func (r permission) match(values map[string]any) bool {
	if len(values) != len(r.Arguments) {
		return false
	}
	for name, allowed := range r.Arguments {
		value, ok := values[name]
		if !ok || !slices.ContainsFunc(allowed, func(candidate any) bool { return reflect.DeepEqual(candidate, value) }) {
			return false
		}
	}
	return true
}
