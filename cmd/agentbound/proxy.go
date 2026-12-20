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

	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type mcpServer struct {
	Executable string   `json:"executable_sha256,omitempty"`
	Writes     []string `json:"writes,omitempty"`
	ReadOnly   bool     `json:"read_only,omitempty"`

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
	audit   *auditStore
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
			if !s.ReadOnly || s.isWrite(name) || s.Pins[name] == "" || params == nil {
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
		for i, n := range s.Writes {
			if slices.Contains(s.Writes[:i], n) || s.ReadOnly || s.Pins[n] == "" {
				return nil, errCatalog
			}
		}
		if len(s.Command) > 0 {
			if !isHexSize(s.Executable, 32) {
				return nil, errCatalog
			}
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

func (s *mcpServer) rawConnect(ctx context.Context) (exchangeFunc, func(), error) {
	if s.transport != nil {
		return func(m message) (message, error) { return s.transport.exchange(ctx, m) }, func() {}, nil
	}
	cmd, file, e := s.worker(ctx)
	if e != nil {
		return nil, nil, e
	}
	defer file.Close()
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

// A marker survives process restarts. Only a trusted operator may remove it
// after reviewing the observed digest and updating the configured pin.
func (p *mcpProxy) check(ctx context.Context, alias string, s *mcpServer, listing map[string]json.RawMessage, name string) (map[string]any, error) {
	if p.audit != nil {
		if _, err := os.Stat(filepath.Join(p.State, alias+"__"+name+".quarantine")); !os.IsNotExist(err) {
			if err != nil {
				return nil, err
			}
			if e := p.audit.observeDefinition(ctx, alias+"__"+name, s, name, nil, ""); !errors.Is(e, errToolQuarantined) {
				return nil, errCatalog
			}
			if err = os.Remove(filepath.Join(p.State, alias+"__"+name+".quarantine")); err != nil {
				return nil, err
			}
			return nil, errToolQuarantined
		}
		if e := p.audit.observeDefinition(ctx, alias+"__"+name, s, name, listing[name], ""); e != nil {
			return nil, e
		}
		_, schema, e := toolDefinition(listing[name], name)
		return schema, e
	}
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

func (p *mcpProxy) resolve(key string) (*mcpServer, string) {
	id, name, ok := strings.Cut(key, "__")
	if !ok || p == nil || p.Servers[id] == nil || p.Servers[id].Pins[name] == "" {
		return nil, ""
	}
	return p.Servers[id], name
}
func (p *mcpProxy) call(ctx context.Context, a arguments) (json.RawMessage, error) {
	return p.dispatch(ctx, a, "", false, 0)
}
func (p *mcpProxy) dispatch(ctx context.Context, a arguments, operation string, preview bool, revision int64) (json.RawMessage, error) {
	id, name, ok := strings.Cut(a.Resource, "__")
	if p == nil || !ok || p.Servers[id] == nil || p.Servers[id].Pins[name] == "" || a.Params == nil {
		return nil, errToolArguments
	}
	s := p.Servers[id]
	if s.isWrite(name) && !preview && (!isHexSize(operation, 16) || revision <= 0 || p.audit == nil) {
		return nil, errToolArguments
	}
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
	schema, e := p.check(ctx, id, s, listing, name)
	if v := facts(ctx); v != nil {
		v.Definition = listing[name]
		v.Quarantined = errors.Is(e, errToolQuarantined)
	}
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
	var def struct {
		Output map[string]any `json:"outputSchema"`
	}
	if json.Unmarshal(listing[name], &def) != nil {
		return nil, errCatalog
	}
	if def.Output != nil {
		if _, e = compileToolSchema(def.Output); e != nil {
			return nil, errCatalog
		}
	}
	if preview {
		return nil, nil
	}
	if !recheck(ctx) {
		return nil, errAccess
	}
	if p.audit != nil {
		if e = p.audit.reserve(ctx, "mcp/"+a.Resource, 60); e != nil {
			return nil, e
		}
		tx, err := p.audit.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		var ok bool
		if err = tx.QueryRowContext(ctx, "SELECT NOT quarantined AND identity=$2 AND approved=$3 AND ($4::bigint=0 OR revision=$4) FROM agentbound_tools WHERE alias=$1 FOR SHARE", a.Resource, s.identity(), s.Pins[name], revision).Scan(&ok); err != nil || !ok {
			return nil, errToolQuarantined
		}
	}
	if !recheck(ctx) {
		return nil, errAccess
	}
	output, e := x.call(name, a.Params, operation)
	if e != nil {
		return nil, e
	}
	if s.transport != nil && bytes.Contains(output, []byte(s.transport.token)) {
		return nil, errCatalog
	}
	if def.Output != nil {
		var result struct {
			Value map[string]any `json:"structuredContent"`
		}
		schema, e := compileToolSchema(def.Output)
		if e != nil || json.Unmarshal(output, &result) != nil || result.Value == nil || schema.Validate(result.Value) != nil {
			return nil, errCatalog
		}
	}
	return output, nil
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
			if d.Decision == "allow" || d.Decision == "require_approval" {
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
			schema, e := p.check(ctx, id, s, listing, name)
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
			if json.Unmarshal(out.body.Bytes(), &d) == nil && out.status == 202 && d.ApprovalID != "" {
				answer["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": "Independent approval required"}}, "structuredContent": d}
			} else if out.status != 200 || d.Decision != "allow" {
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
	if p.audit != nil {
		actor := os.Getenv("AGENTBOUND_TOOL_ADMIN_NAME")
		if !profileName.MatchString(actor) {
			return errAccess
		}
		return p.audit.observeDefinition(ctx, resource, s, name, listing[name], actor)
	}
	return os.Remove(filepath.Join(p.State, resource+".quarantine"))
}
