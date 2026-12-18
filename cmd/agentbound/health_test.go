package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadiness(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{nil, http.StatusNoContent},
		{errors.New("private database detail"), http.StatusServiceUnavailable},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		readiness(func(context.Context) error { return tc.err })(w, r)
		if w.Code != tc.code || strings.Contains(w.Body.String(), "private database detail") {
			t.Fatalf("readiness returned %d, %q", w.Code, w.Body)
		}
	}
}
