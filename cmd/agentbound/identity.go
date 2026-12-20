package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

type keyRing struct {
	Active string            `json:"active"`
	Keys   map[string]string `json:"keys"`
}

func loadRing(path string) (keyRing, error) {
	var k keyRing
	info, e := os.Stat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return k, errDelegation
	}
	raw, e := os.ReadFile(path)
	if e != nil || strictDecode(raw, &k) != nil || k.Keys[k.Active] == "" {
		return k, errDelegation
	}
	for name, value := range k.Keys {
		if !profileName.MatchString(name) || !isHexSize(value, 32) {
			return k, errDelegation
		}
	}
	return k, nil
}
func (k keyRing) issue(c delegation) (string, error) {
	key, e := hex.DecodeString(k.Keys[k.Active])
	if e != nil || len(key) != 32 {
		return "", errDelegation
	}
	encode := func(x any) string { b, _ := json.Marshal(x); return base64.RawURLEncoding.EncodeToString(b) }
	body := encode(map[string]string{"kid": k.Active, "alg": "HS256", "typ": "agentbound-delegation+jwt"}) + "." + encode(c)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
func issueRegistered(id string) (string, error) {
	a, e := readAccess(os.Getenv("AGENTBOUND_ACCESS_POLICY"))
	if e != nil || a == nil {
		return "", errAccess
	}
	c := a.Grants[id]
	if c.Issuer != os.Getenv("AGENTBOUND_ISSUER") || !a.chain(c, time.Now()) {
		return "", errDelegation
	}
	ring, e := loadRing(os.Getenv("AGENTBOUND_KEY_RING"))
	if e != nil {
		return "", e
	}
	return ring.issue(c)
}

// Registration is authoritative even when the grant came from introspection.
// A descendant may narrow a session. Use a checked transfer to change owners.
func (a *accessPolicy) chain(c delegation, now time.Time) bool {
	for depth := 0; depth < 16; depth++ {
		registered, ok := a.Grants[c.ID]
		if !ok || !reflect.DeepEqual(registered, c) || !a.active(c) || c.Audience != audience || c.Issuer == "" || c.User == "" || c.Session == "" || c.Agent == "" || c.NotBefore > now.Unix() || c.ExpiresAt <= now.Unix() || c.ExpiresAt-c.NotBefore > 3600 || len(c.Scopes) == 0 || slices.Contains(a.Disabled, c.Agent) {
			return false
		}
		for _, scope := range c.Scopes {
			if !a.permits(c, proposal{Tool: scope.Tool, Arguments: arguments{Resource: scope.Resource}}, true) {
				return false
			}
		}
		if c.Parent == "" {
			return true
		}
		parent, ok := a.Grants[c.Parent]
		if !ok || parent.ID != c.Parent || ownerOf(parent) != ownerOf(c) || parent.ExpiresAt < c.ExpiresAt || parent.NotBefore > c.NotBefore || c.Attested && !parent.Attested || c.PublicTask != parent.PublicTask {
			return false
		}
		for _, scope := range c.Scopes {
			if !slices.Contains(parent.Scopes, scope) {
				return false
			}
		}
		for _, id := range parent.Context {
			if !slices.Contains(c.Context, id) {
				return false
			}
		}
		c = parent
	}
	return false
}

type reviewAuthority struct {
	Name      string   `json:"name"`
	Tenant    string   `json:"tenant"`
	Risk      string   `json:"risk"`
	Resources []string `json:"resources"`
	TokenHash string   `json:"token_sha256"`
}

func (v reviewAuthority) permits(raw []byte) bool {
	if v.Name == "configured_reviewer" {
		return true
	}
	var b approvalBinding
	return json.Unmarshal(raw, &b) == nil && b.User != "" && b.User != v.Name && b.Agent != v.Name && v.Tenant == b.Tenant && v.Risk == b.Risk && slices.Contains(v.Resources, b.Proposal.Arguments.Resource)
}
func (s *approvalService) who(r *http.Request) (reviewAuthority, bool) {
	if s.reviewFile == "" {
		return reviewAuthority{Name: "configured_reviewer"}, s.reviewer != "" && matchesBearer(r, s.reviewer)
	}
	raw, e := os.ReadFile(s.reviewFile)
	var reviewers []reviewAuthority
	if e != nil || strictDecode(raw, &reviewers) != nil || len(r.Header.Values("Authorization")) != 1 {
		return reviewAuthority{}, false
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !isHexSize(token, 32) {
		return reviewAuthority{}, false
	}
	hash := sha256.Sum256([]byte(token))
	var result reviewAuthority
	for _, v := range reviewers {
		if !profileName.MatchString(v.Name) || v.Name == "configured_reviewer" || v.Tenant == "" || v.Risk != "high" || !isHexSize(v.TokenHash, 32) || len(v.Resources) == 0 {
			return reviewAuthority{}, false
		}
		if hmac.Equal([]byte(v.TokenHash), []byte(hex.EncodeToString(hash[:]))) {
			if result.Name != "" {
				return reviewAuthority{}, false
			}
			result = v
		}
	}
	return result, result.Name != ""
}

type recheckKey struct{}

func recheck(ctx context.Context) bool {
	fn, _ := ctx.Value(recheckKey{}).(func() bool)
	return ctx.Err() == nil && (fn == nil || fn())
}
