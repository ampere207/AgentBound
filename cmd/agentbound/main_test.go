package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "probe" {
		_, fileErr := os.ReadFile(os.Args[2])
		_, netErr := net.DialTimeout("tcp", os.Args[3], time.Second)
		if fileErr == nil || netErr == nil || os.Getenv("TEST_PRIVATE") != "" || os.WriteFile("/test", nil, 0600) == nil {
			os.Exit(1)
		}
		os.Stdout.WriteString("isolated")
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == "fixture" {
		if err := serveFixture(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func signDelegation(t *testing.T, claims delegation, key []byte) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode([]byte(`{"alg":"HS256","typ":"agentbound-delegation+jwt"}`)) + "." + encode(payload)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + encode(mac.Sum(nil))
}

func TestInvocation(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := newPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	registry, err := newToolRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	otherKey := bytes.Repeat([]byte{1}, 32)
	auth := verifier{issuer: "test-issuer", key: key}
	now := time.Now()
	valid := delegation{
		Issuer: auth.issuer, Audience: audience, Agent: "agent", User: "user", Session: "session",
		ExpiresAt: now.Add(time.Minute).Unix(),
		Scopes:    []capability{{Tool: "fixture_read", Resource: "public/welcome"}},
	}
	expired, wrongAudience, wrongIssuer, missingUser, noScope, broadScope := valid, valid, valid, valid, valid, valid
	expired.ExpiresAt = now.Unix()
	wrongAudience.Audience = "other"
	wrongIssuer.Issuer = "other"
	missingUser.User = ""
	noScope.Scopes = nil
	broadScope.Scopes = []capability{{Tool: "fixture_read", Resource: "private/welcome"}}
	dispatches := 0
	h := invokeTool(auth, rules, nil, nil, "", func(ctx context.Context, _ delegation, p proposal) (json.RawMessage, error) {
		dispatches++
		return executeFixture(ctx, binary, registry, p)
	})
	const allowed = `{"tool":"fixture_read","arguments":{"resource":"public/welcome"}}`
	private := strings.Replace(allowed, "public/welcome", "private/welcome", 1)
	token := signDelegation(t, valid, key)
	for _, tc := range []struct {
		name, body, token, session, reason string
		status                             int
	}{
		{"missing token", allowed, "", valid.Session, "invalid_delegation", 401},
		{"wrong signer", allowed, signDelegation(t, valid, otherKey), valid.Session, "invalid_delegation", 401},
		{"wrong audience", allowed, signDelegation(t, wrongAudience, key), valid.Session, "invalid_delegation", 401},
		{"wrong issuer", allowed, signDelegation(t, wrongIssuer, key), valid.Session, "invalid_delegation", 401},
		{"expired", allowed, signDelegation(t, expired, key), valid.Session, "invalid_delegation", 401},
		{"missing user", allowed, signDelegation(t, missingUser, key), valid.Session, "invalid_delegation", 401},
		{"cross session", allowed, token, "other", "session_mismatch", 403},
		{"missing scope", allowed, signDelegation(t, noScope, key), valid.Session, "outside_delegated_scope", 403},
		{"unauthorized argument", private, token, valid.Session, "outside_delegated_scope", 403},
		{"scoped but forbidden", private, signDelegation(t, broadScope, key), valid.Session, "outside_fixture_policy", 403},
		{"duplicate resource", `{"tool":"fixture_read","arguments":{"resource":"private/welcome","resource":"public/welcome"}}`, token, valid.Session, "invalid_request", 400},
		{"trailing input", allowed + " {}", token, valid.Session, "invalid_request", 400},
		{"allowed", allowed, token, valid.Session, "fixture_policy", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := dispatches
			req := httptest.NewRequest(http.MethodPost, "/v1/invoke", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-AgentBound-Session", tc.session)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var got decision
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != tc.status || got.Reason != tc.reason {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
			if tc.status == 200 {
				if dispatches != before+1 || !bytes.Contains(got.Result, []byte(`"invocations":1`)) {
					t.Fatalf("missing fixture invocation: %s", w.Body)
				}
			} else if dispatches != before {
				t.Fatal("denied request dispatched")
			}
		})
	}
}
