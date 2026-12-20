package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const audience = "agentbound-gateway"

type capability struct {
	Tool     string `json:"tool"`
	Resource string `json:"resource"`
}

type delegation struct {
	Parent     string `json:"parent,omitempty"`
	Attested   bool   `json:"attested,omitempty"`
	PublicTask string `json:"public_task_sha256,omitempty"`

	Tenant    string       `json:"tenant,omitempty"`
	Task      string       `json:"task,omitempty"`
	ID        string       `json:"jti,omitempty"`
	Context   []string     `json:"context,omitempty"`
	Issuer    string       `json:"iss"`
	Audience  string       `json:"aud"`
	Agent     string       `json:"sub"`
	User      string       `json:"user"`
	Session   string       `json:"sid"`
	ExpiresAt int64        `json:"exp"`
	NotBefore int64        `json:"nbf"`
	Scopes    []capability `json:"scopes"`
}

type verifier struct {
	ring         string
	registration string
	remote       *introspector
	issuer       string
	key          []byte
}

var errDelegation = errors.New("invalid delegation")

func (v verifier) authenticate(r *http.Request, now time.Time) (delegation, error) {
	var claims delegation
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return claims, errDelegation
	}
	scheme, token, ok := strings.Cut(headers[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(token) > 8192 {
		return claims, errDelegation
	}
	if token == "" {
		return claims, errDelegation
	}
	if v.remote != nil {
		grant, e := v.remote.verify(r.Context(), token)
		if e != nil {
			return claims, e
		}
		return v.validate(grant, time.Now())
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errDelegation
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	signature, err := decode(parts[2])
	if err != nil {
		return claims, errDelegation
	}
	key := v.key
	if v.ring != "" {
		ring, e := loadRing(v.ring)
		var fields struct{ Kid string }
		raw, err := decode(parts[0])
		if err != nil || e != nil || json.Unmarshal(raw, &fields) != nil || ring.Keys[fields.Kid] == "" {
			return claims, errDelegation
		}
		key, _ = hex.DecodeString(ring.Keys[fields.Kid])
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return claims, errDelegation
	}

	header, err := decode(parts[0])
	if err != nil {
		return claims, errDelegation
	}
	var algorithm, tokenType, kid string
	decoder := json.NewDecoder(bytes.NewReader(header))
	if err := readObject(decoder, map[string]func() error{
		"kid": func() error { return decoder.Decode(&kid) }, "alg": func() error { return decoder.Decode(&algorithm) },
		"typ": func() error { return decoder.Decode(&tokenType) },
	}); err != nil {
		return claims, errDelegation
	}
	if _, err := decoder.Token(); err != io.EOF ||
		(v.ring == "") != (kid == "") || algorithm != "HS256" || tokenType != "agentbound-delegation+jwt" {
		return claims, errDelegation
	}

	payload, err := decode(parts[1])
	if err != nil || decodeClaims(payload, &claims) != nil {
		return delegation{}, errDelegation
	}
	return v.validate(claims, now)
}
func (v verifier) validate(claims delegation, now time.Time) (delegation, error) {
	ts := now.Unix()
	if len(v.key) < 32 || v.issuer == "" || claims.Issuer != v.issuer ||
		claims.Audience != audience || strings.TrimSpace(claims.Agent) == "" ||
		strings.TrimSpace(claims.User) == "" || strings.TrimSpace(claims.Session) == "" ||
		claims.ExpiresAt <= ts || claims.NotBefore > ts {
		return delegation{}, errDelegation
	}
	if v.registration != "" {
		a, e := readAccess(v.registration)
		if e != nil || a == nil || !a.chain(claims, now) {
			return delegation{}, errDelegation
		}
	}
	return claims, nil
}
