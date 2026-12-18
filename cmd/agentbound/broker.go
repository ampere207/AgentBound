package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const reviewedSinkRevision = "reviewed-sink-v1"

type credentialBroker struct {
	destination string
	token       string
	client      *http.Client
}

func newCredentialBroker(destination, token string) (*credentialBroker, error) {
	u, err := url.Parse(destination)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "/deliver" || u.Hostname() == "" || !isHexSize(token, 32) {
		return nil, errors.New("invalid reviewed sink URL or credential")
	}
	switch u.Scheme {
	case "https":
	case "http":
		switch u.Hostname() {
		case "127.0.0.1", "::1", "reviewed-sink":
		default:
			return nil, errors.New("reviewed sink requires HTTPS outside the demo network")
		}
	default:
		return nil, errors.New("invalid reviewed sink scheme")
	}
	return &credentialBroker{
		destination: u.String(), token: token,
		client: &http.Client{
			Transport: &http.Transport{},
			Timeout:   3 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (b *credentialBroker) deliver(ctx context.Context, text string) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.destination, strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	reply, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent {
		return nil, errors.New("reviewed sink rejected delivery")
	}
	return json.RawMessage(`{"delivered_to":"sink/reviewed"}`), nil
}

type reviewedSink struct {
	token string
	mu    sync.Mutex
	last  []byte
}

func (s *reviewedSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !matchesBearer(r, s.token) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxModelOutput))
	if err != nil || len(bytes.TrimSpace(body)) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.last = body
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
