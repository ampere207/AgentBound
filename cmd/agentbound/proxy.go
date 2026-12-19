package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type mcpServer struct {
	AgentReads map[string]map[string]any  `json:"agent_reads,omitempty"`
	Labels     map[string]confidentiality `json:"labels,omitempty"`
	Name       string                     `json:"name"`
	URL        string                     `json:"url"`
	TokenEnv   string                     `json:"token_env"`
	Command    []string                   `json:"command"`
	Pins       map[string]string          `json:"pins"`
	transport  *httpMCP
}
type mcpProxy struct {
	Servers map[string]*mcpServer `json:"servers"`
	State   string                `json:"state"`
	mu      sync.Mutex
}

var errCatalog = errors.New("invalid MCP catalog or configuration")

func strictDecode(raw []byte, v any) error {
	if _, err := readJSONValue(json.NewDecoder(bytes.NewReader(raw))); err != nil {
		return errCatalog
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errCatalog
	}
	if _, err := d.Token(); err != io.EOF {
		return errCatalog
	}
	return nil
}

func loadProxy(path string) (*mcpProxy, error) {
	if path == "" {
		return nil, nil
	}
	raw, e := os.ReadFile(path)
	var p mcpProxy
	if e != nil || strictDecode(raw, &p) != nil || len(p.Servers) == 0 || !filepath.IsAbs(p.State) {
		return nil, errCatalog
	}
	if e = os.MkdirAll(p.State, 0700); e != nil {
		return nil, e
	}
	for id, s := range p.Servers {
		if s == nil || !profileName.MatchString(id) || strings.Contains(id, "__") || s.Name == "" || len(s.Pins) == 0 {
			return nil, errCatalog
		}
		for name, params := range s.AgentReads {
			if s.Pins[name] == "" || params == nil {
				return nil, errCatalog
			}
		}
		for name, v := range s.Labels {
			if s.Pins[name] == "" || v < public || v > restricted {
				return nil, errCatalog
			}
		}
		for name, pin := range s.Pins {
			if !profileName.MatchString(name) || !isHexSize(pin, 32) || strings.Contains(name, "__") || len(id)+len(name) > 62 {
				return nil, errCatalog
			}
		}
		if len(s.Command) > 0 {
			if s.URL != "" || s.TokenEnv != "" || !filepath.IsAbs(s.Command[0]) {
				return nil, errCatalog
			}
		} else {
			token := os.Getenv(s.TokenEnv)
			if !validMCPCredential(token, os.Getenv("AGENTBOUND_DELEGATION_KEY"), os.Getenv("AGENTBOUND_REVIEWER_TOKEN"), os.Getenv("AGENTBOUND_SINK_TOKEN"), os.Getenv("AGENTBOUND_MODEL_TOKEN")) {
				return nil, errCatalog
			}
			s.transport, e = newHTTPMCP(s.URL, token)
			if e != nil || s.transport == nil {
				return nil, errCatalog
			}
		}
	}
	return &p, nil
}

type exchangeFunc func(message) (message, error)

func (s *mcpServer) connect(ctx context.Context) (exchangeFunc, func(), error) {
	if s.transport != nil {
		return func(m message) (message, error) { return s.transport.exchange(ctx, m) }, func() {}, nil
	}
	cmd := exec.CommandContext(ctx, s.Command[0], s.Command[1:]...)
	cmd.Env = []string{}
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		in.Close()
		return nil, nil, e
	}
	if e = cmd.Start(); e != nil {
		in.Close()
		out.Close()
		return nil, nil, e
	}
	reader := bufio.NewScanner(out)
	return func(req message) (reply message, err error) {
		if err = json.NewEncoder(in).Encode(req); err != nil || req.ID == 0 {
			return
		}
		if !reader.Scan() || json.Unmarshal(reader.Bytes(), &reply) != nil {
			err = errCatalog
		}
		return
	}, func() { in.Close(); out.Close(); cmd.Process.Kill(); cmd.Wait() }, nil
}

func rpc(x exchangeFunc, id int, method string, params any) (json.RawMessage, error) {
	r, e := x(message{Version: "2.0", ID: id, Method: method, Params: params})
	if e != nil || id == 0 {
		return nil, e
	}
	if r.Version != "2.0" || r.ID != id || r.Method != "" || r.Error != nil || len(r.Result) == 0 {
		return nil, errCatalog
	}
	return r.Result, nil
}

func (s *mcpServer) discover(x exchangeFunc) (map[string]json.RawMessage, error) {
	init, e := rpc(x, 1, "initialize", map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "AgentBound", "version": version}})
	var hello struct {
		ProtocolVersion string
		ServerInfo      struct{ Name string }
		Capabilities    struct{ Tools *struct{} }
	}
	if e != nil || json.Unmarshal(init, &hello) != nil || hello.ProtocolVersion != protocolVersion || hello.ServerInfo.Name != s.Name || hello.Capabilities.Tools == nil {
		return nil, errCatalog
	}
	if _, e = rpc(x, 0, "notifications/initialized", nil); e != nil {
		return nil, e
	}
	result := map[string]json.RawMessage{}
	var params any
	for page := 0; page < 16; page++ {
		raw, e := rpc(x, 2+page, "tools/list", params)
		var listing struct {
			Tools      []json.RawMessage
			NextCursor string
		}
		if e != nil || json.Unmarshal(raw, &listing) != nil || listing.Tools == nil {
			return nil, errCatalog
		}
		for _, item := range listing.Tools {
			var tool struct{ Name string }
			if json.Unmarshal(item, &tool) != nil || tool.Name == "" || result[tool.Name] != nil {
				return nil, errCatalog
			}
			result[tool.Name] = item
		}
		if listing.NextCursor == "" {
			return result, nil
		}
		params = map[string]string{"cursor": listing.NextCursor}
	}
	return nil, errCatalog
}

// A marker survives process restarts. Only a trusted operator may remove it
// after reviewing the observed digest and updating the configured pin.
func (p *mcpProxy) check(alias string, s *mcpServer, listing map[string]json.RawMessage, name string) (map[string]any, error) {
	marker := filepath.Join(p.State, alias+"__"+name+".quarantine")
	if _, e := os.Stat(marker); !os.IsNotExist(e) {
		return nil, errToolQuarantined
	}
	pin, schema, e := toolDefinition(listing[name], name)
	if e != nil || pin != s.Pins[name] {
		if e = os.WriteFile(marker, []byte(pin+"\n"), 0600); e != nil {
			return nil, e
		}
		return nil, errToolQuarantined
	}
	return schema, nil
}

func (p *mcpProxy) call(ctx context.Context, a arguments) (json.RawMessage, error) {
	id, name, ok := strings.Cut(a.Resource, "__")
	if p == nil || !ok || p.Servers[id] == nil || p.Servers[id].Pins[name] == "" || a.Params == nil {
		return nil, errToolArguments
	}
	s := p.Servers[id]
	p.mu.Lock()
	defer p.mu.Unlock()
	x, close, e := s.connect(ctx)
	if e != nil {
		return nil, e
	}
	defer close()
	listing, e := s.discover(x)
	if e != nil {
		return nil, e
	}
	schema, e := p.check(id, s, listing, name)
	if e != nil {
		return nil, e
	}
	compiled, e := compileToolSchema(schema)
	if e != nil || compiled.Validate(a.Params) != nil {
		return nil, errToolArguments
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return rpc(x, 20, "tools/call", map[string]any{"name": name, "arguments": a.Params})
}

func (p *mcpProxy) list(ctx context.Context, c delegation, rules policy) ([]map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tools := []map[string]any{}
	for id, s := range p.Servers {
		var allowed []string
		for name := range s.Pins {
			d, e := rules.evaluate(ctx, c, c.Session, proposal{Tool: "mcp_call", Arguments: arguments{Resource: id + "__" + name}})
			if e != nil {
				return nil, e
			}
			if d.Decision == "allow" {
				allowed = append(allowed, name)
			}
		}
		if len(allowed) == 0 {
			continue
		}
		x, close, e := s.connect(ctx)
		if e != nil {
			return nil, e
		}
		listing, e := s.discover(x)
		close()
		if e != nil {
			return nil, e
		}
		for _, name := range allowed {
			schema, e := p.check(id, s, listing, name)
			if errors.Is(e, errToolQuarantined) {
				continue
			}
			if e != nil {
				return nil, e
			}
			if _, e = compileToolSchema(schema); e != nil {
				return nil, e
			}
			var tool map[string]any
			if json.Unmarshal(listing[name], &tool) != nil {
				return nil, errCatalog
			}
			delete(tool, "outputSchema")
			tool["name"] = id + "__" + name
			tools = append(tools, tool)
		}
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i]["name"].(string) < tools[j]["name"].(string) })
	return tools, nil
}

func (p *mcpProxy) handler(auth verifier, rules policy, invoke http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		c, e := auth.authenticate(r, time.Now())
		sessions := r.Header.Values("X-AgentBound-Session")
		if e != nil || len(sessions) != 1 || sessions[0] != c.Session || len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(403)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var q struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if e != nil || strictDecode(raw, &q) != nil || q.JSONRPC != "2.0" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		answer := map[string]any{"jsonrpc": "2.0", "id": q.ID}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		switch q.Method {
		case "initialize":
			answer["result"] = map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "AgentBound", "version": version}}
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			tools, e := p.list(ctx, c, rules)
			if e != nil {
				w.WriteHeader(503)
				return
			}
			answer["result"] = map[string]any{"tools": tools}
		case "tools/call":
			var in struct {
				Name      string
				Arguments map[string]any
				Meta      json.RawMessage `json:"_meta"`
			}
			if strictDecode(q.Params, &in) != nil {
				w.WriteHeader(400)
				return
			}
			if in.Arguments == nil {
				in.Arguments = map[string]any{}
			}
			body, _ := json.Marshal(proposal{Tool: "mcp_call", Arguments: arguments{Resource: in.Name, Params: in.Arguments}})
			request := r.Clone(ctx)
			request.Body = io.NopCloser(bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			out := &reviewBuffer{header: http.Header{}, status: 200}
			invoke.ServeHTTP(out, request)
			if id := out.Header().Get("X-AgentBound-Request-ID"); id != "" {
				w.Header().Set("X-AgentBound-Request-ID", id)
			}
			var d decision
			if json.Unmarshal(out.body.Bytes(), &d) != nil || out.status != 200 || d.Decision != "allow" {
				answer["error"] = rpcError{Code: -32001, Message: "operation denied or unavailable"}
			} else {
				answer["result"] = map[string]any{"content": []any{map[string]string{"type": "text", "text": string(d.Result)}}, "structuredContent": d.Result}
			}
		default:
			answer["error"] = rpcError{Code: -32601, Message: "unsupported method"}
		}
		json.NewEncoder(w).Encode(answer)
	}
}

// Reapproval requires local registry write authority, an explicitly selected
// digest and a fresh match against both configuration and the live server.
func (p *mcpProxy) reapprove(ctx context.Context, resource, digest string) error {
	id, name, ok := strings.Cut(resource, "__")
	if p == nil || !ok || p.Servers[id] == nil || !isHexSize(digest, 32) {
		return errCatalog
	}
	s := p.Servers[id]
	if s.Pins[name] != digest {
		return errCatalog
	}
	x, close, e := s.connect(ctx)
	if e != nil {
		return e
	}
	defer close()
	listing, e := s.discover(x)
	if e != nil {
		return e
	}
	pin, schema, e := toolDefinition(listing[name], name)
	if e != nil || pin != digest {
		return errCatalog
	}
	if _, e = compileToolSchema(schema); e != nil {
		return e
	}
	return os.Remove(filepath.Join(p.State, resource+".quarantine"))
}
