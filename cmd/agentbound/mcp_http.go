package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type httpMCP struct {
	endpoint, token string
	client          *http.Client
}

func newHTTPMCP(endpoint, token string) (*httpMCP, error) {
	if endpoint == "" && token == "" {
		return nil, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Path == "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !isHexSize(token, 32) {
		return nil, errors.New("set a valid MCP HTTP endpoint and 32-byte token in hex")
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "mcp-fixture"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, errors.New("MCP HTTP requires HTTPS outside the isolated demo")
	}
	return &httpMCP{
		endpoint: u.String(), token: token,
		client: &http.Client{
			Transport: &http.Transport{},
			Timeout:   3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (m *httpMCP) execute(ctx context.Context, registry *toolRegistry, p proposal) (json.RawMessage, error) {
	return executeMCP(ctx, registry, p, func(request message) (message, error) {
		return m.exchange(ctx, request)
	})
}

func (m *httpMCP) exchange(ctx context.Context, request message) (message, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return message{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(payload))
	if err != nil {
		return message{}, err
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.token)
	if request.Method != "initialize" {
		req.Header.Set("MCP-Protocol-Version", protocolVersion)
	}
	response, err := m.client.Do(req)
	if err != nil {
		return message{}, err
	}
	defer response.Body.Close()
	if len(response.Header.Values("MCP-Session-Id")) != 0 {
		return message{}, errors.New("stateful MCP HTTP is unsupported")
	}
	if request.ID == 0 && response.StatusCode == http.StatusAccepted {
		return message{}, nil
	}
	contentType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if request.ID == 0 || response.StatusCode != http.StatusOK || contentType != "application/json" {
		return message{}, errors.New("unsupported MCP HTTP response")
	}
	const maxResponse = 65536
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return message{}, errors.New("MCP HTTP response exceeds size limit or could not be read")
	}
	var reply message
	if err := json.Unmarshal(data, &reply); err != nil {
		return message{}, errors.New("invalid MCP HTTP response")
	}
	return reply, nil
}

func httpFixture(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", readiness())
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !matchesBearer(r, token) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if contentType != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var req struct {
			Version string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err != nil || json.Unmarshal(data, &req) != nil || req.Version != "2.0" ||
			(req.Method != "initialize" && r.Header.Get("MCP-Protocol-Version") != protocolVersion) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" && req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.ID == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := message{Version: "2.0", ID: req.ID}
		switch req.Method {
		case "initialize":
			reply.Result = json.RawMessage(fixtureInit)
		case "tools/list":
			reply.Result = json.RawMessage(`{"tools":[` + fixtureTool + `]}`)
		case "tools/call":
			var params struct {
				Name      string    `json:"name"`
				Arguments arguments `json:"arguments"`
			}
			if json.Unmarshal(req.Params, &params) != nil || params.Name != "fixture_read" ||
				params.Arguments.Resource != "public/welcome" || len(params.Arguments.Inputs) != 0 {
				reply.Error = &rpcError{Code: -32602, Message: "invalid fixture arguments"}
				break
			}
			reply.Result = fixtureOutput(1)
		default:
			reply.Error = &rpcError{Code: -32601, Message: "unknown method"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
	return mux
}

func validMCPCredential(token string, others ...string) bool {
	for _, other := range others {
		if strings.EqualFold(token, other) {
			return false
		}
	}
	return true
}
