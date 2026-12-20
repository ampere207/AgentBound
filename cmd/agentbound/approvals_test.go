package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestApprovalLifecycle(t *testing.T) {
	dsn := os.Getenv("AGENTBOUND_TEST_APPROVAL_DATABASE_URL")
	if dsn == "" {
		t.Skip("approval test needs a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := approvalStore{db: db}
	if err := store.init(ctx); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	auth := verifier{issuer: "test-issuer", key: key}
	claims := delegation{
		Issuer: auth.issuer, Audience: audience, Agent: "agent", User: "user", Session: "session",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		Scopes:    []capability{{Tool: "flow_deliver", Resource: "sink/reviewed"}},
	}
	token := signDelegation(t, claims, key)
	rules, err := newPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	flows := newFlowRuntime()
	var dispatches atomic.Int32
	sinkToken := strings.Repeat("ab", 32)
	broker, err := newCredentialBroker("http://127.0.0.1:8081/deliver", sinkToken)
	if err != nil {
		t.Fatal(err)
	}
	sink := &reviewedSink{token: sinkToken}
	broker.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		dispatches.Add(1)
		w := httptest.NewRecorder()
		sink.ServeHTTP(w, r)
		return w.Result(), nil
	})
	reviewer := strings.Repeat("cd", 32)
	service := &approvalService{store: store, reviewer: reviewer, flows: flows, broker: broker}
	secondDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer secondDB.Close()
	second := *service
	second.store = approvalStore{secondDB}
	var alternate atomic.Int32
	gateway := invokeTool(auth, rules, service, nil, "", func(context.Context, delegation, proposal) (json.RawMessage, error) {
		return nil, fmt.Errorf("ordinary dispatch used for reviewed operation")
	})
	artifact := func() string {
		t.Helper()
		result, err := flows.execute(ctx, claims, proposal{Tool: "flow_read", Arguments: arguments{Resource: "fixture/customer"}})
		var reply struct {
			ID string `json:"artifact"`
		}
		if err != nil || json.Unmarshal(result, &reply) != nil || reply.ID == "" {
			t.Fatalf("fixture artifact error=%v", err)
		}
		return reply.ID
	}
	invoke := func(artifactID, approvalID string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"tool":"flow_deliver","arguments":{"resource":"sink/reviewed","inputs":[%q]}}`, artifactID)
		req := httptest.NewRequest(http.MethodPost, "/v1/invoke", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-AgentBound-Session", claims.Session)
		if approvalID != "" {
			req.Header.Set("X-AgentBound-Approval", approvalID)
		}
		w := httptest.NewRecorder()
		if approvalID != "" && alternate.Add(1)%2 == 1 {
			invokeTool(auth, rules, &second, nil, "", flows.execute).ServeHTTP(w, req)
		} else {
			gateway.ServeHTTP(w, req)
		}
		return w
	}
	review := func(method, id, credential, digest string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/approvals/"+id, nil)
		req.SetPathValue("id", id)
		req.Header.Set("Authorization", "Bearer "+credential)
		if digest != "" {
			req.Header.Set("If-Match", `"`+digest+`"`)
		}
		w := httptest.NewRecorder()
		service.review(w, req)
		return w
	}
	requestApproval := func(id string) approvalRecord {
		t.Helper()
		pending := invoke(id, "")
		var d decision
		if pending.Code != http.StatusAccepted || json.Unmarshal(pending.Body.Bytes(), &d) != nil || d.ApprovalID == "" {
			t.Fatalf("approval response: %d %s", pending.Code, pending.Body)
		}
		read := review(http.MethodGet, d.ApprovalID, reviewer, "")
		var record approvalRecord
		if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &record) != nil || record.Digest == "" {
			t.Fatalf("review response: %d %s", read.Code, read.Body)
		}
		if bytes.Contains(record.Request, []byte("Synthetic customer record")) {
			t.Fatal("review exposed raw artifact contents")
		}
		return record
	}

	id, modified := artifact(), artifact()
	for _, action := range []string{"reject", "cancel"} {
		record := requestApproval(id)
		if action == "cancel" {
			review("POST", record.ID, reviewer, record.Digest)
		}
		req := httptest.NewRequest("POST", "/?action="+action, nil)
		req.SetPathValue("id", record.ID)
		req.Header.Set("Authorization", "Bearer "+reviewer)
		req.Header.Set("If-Match", `"`+record.Digest+`"`)
		w := httptest.NewRecorder()
		service.review(w, req)
		if w.Code != 204 || invoke(id, record.ID).Code != 403 || dispatches.Load() != 0 {
			t.Fatal(action)
		}
	}
	record := requestApproval(id)
	if got := review(http.MethodPost, record.ID, token, record.Digest); got.Code != http.StatusUnauthorized {
		t.Fatalf("agent approved its own request: %d", got.Code)
	}
	if got := review(http.MethodPost, record.ID, reviewer, strings.Repeat("0", 64)); got.Code != http.StatusPreconditionFailed {
		t.Fatalf("review of wrong digest returned %d", got.Code)
	}
	if got := invoke(id, record.ID); got.Code != http.StatusForbidden {
		t.Fatalf("pending approval returned %d", got.Code)
	}
	if got := review(http.MethodPost, record.ID, reviewer, record.Digest); got.Code != http.StatusNoContent {
		t.Fatalf("approval returned %d", got.Code)
	}
	if got := invoke(modified, record.ID); got.Code != http.StatusForbidden {
		t.Fatalf("modified operation returned %d", got.Code)
	}

	expired := requestApproval(id)
	if got := review(http.MethodPost, expired.ID, reviewer, expired.Digest); got.Code != http.StatusNoContent {
		t.Fatalf("expiry fixture approval returned %d", got.Code)
	}
	if _, err := db.ExecContext(ctx, `UPDATE agentbound_approvals SET expires_at = clock_timestamp() WHERE id = $1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	if got := invoke(id, expired.ID); got.Code != http.StatusForbidden || dispatches.Load() != 0 {
		t.Fatalf("expired approval response=%d calls=%d", got.Code, dispatches.Load())
	}

	var wg sync.WaitGroup
	statuses := make(chan int, 8)
	for range cap(statuses) {
		wg.Go(func() { statuses <- invoke(id, record.ID).Code })
	}
	wg.Wait()
	close(statuses)
	allows := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			allows++
		case http.StatusForbidden:
		default:
			t.Fatalf("unexpected concurrent response %d", status)
		}
	}
	if allows != 1 || dispatches.Load() != 1 || !strings.Contains(string(sink.last), "Synthetic customer record") {
		t.Fatalf("allows=%d dispatches=%d", allows, dispatches.Load())
	}
}

func TestReviewedSinkRequiresBrokerCredential(t *testing.T) {
	sink := &reviewedSink{token: strings.Repeat("ab", 32)}
	req := httptest.NewRequest(http.MethodPost, "/deliver", strings.NewReader("synthetic"))
	w := httptest.NewRecorder()
	sink.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || sink.last != nil {
		t.Fatal("uncredentialed request reached the sink")
	}
}
