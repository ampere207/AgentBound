package main

import (
	"context"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestEventResume(t *testing.T) {
	a := securityStore(t)
	o := operations{audit: a}
	ctx := context.Background()
	id, _ := randomAuditID()
	for range 51 {
		if e := a.append(ctx, auditEvent{Operation: "test", Decision: "deny", RequestID: id}); e != nil {
			t.Fatal(e)
		}
	}
	for _, path := range []string{"stream", "search"} {
		req := httptest.NewRequest("GET", "/v1/ops/"+path+"?decision=deny&q="+id, nil)
		first, e := o.page(ctx, req, 0)
		if e != nil || !first.More || len(first.Events) != 50 {
			t.Fatal(path, e)
		}
		last, e := o.page(ctx, req, first.Cursor)
		if e != nil || last.More || len(last.Events) != 1 {
			t.Fatal(path, e)
		}
		req.URL.RawQuery = "ledger=old"
		if _, e = o.page(ctx, req, last.Cursor); e == nil {
			t.Fatal("stale ledger")
		}
	}
}
func TestDependencyDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if dependency("synthetic", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })(ctx) == nil {
		t.Fatal("missing readiness failure")
	}
}

func TestCapacityDenial(t *testing.T) {
	f := newFlowRuntime()
	store := f.artifacts.(*memoryArtifacts)
	for i := range maxFlowArtifacts {
		store.items[strconv.Itoa(i)] = storedFlowData{data: flowData{expires: time.Now().Add(time.Minute)}}
	}
	calls := 0
	f.deliver = func(context.Context, string, string) error { calls++; return nil }
	_, err := f.execute(context.Background(), delegation{ExpiresAt: time.Now().Unix() + 60}, proposal{Tool: "flow_read", Arguments: arguments{Resource: "fixture/public"}})
	if err != errArtifactCapacity || calls != 0 || len(store.items) != maxFlowArtifacts {
		t.Fatal("capacity", err)
	}
}
