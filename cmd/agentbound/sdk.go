package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"io"
	"sync"
)

// The SDK negotiates sessions and validates protocol results. The adapter keeps
// the original definition bytes so unknown metadata cannot disappear before pinning.
type sdkWire struct {
	exchange exchangeFunc
	replies  chan jsonrpc.Message
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	last     json.RawMessage
}

func (w *sdkWire) Connect(context.Context) (sdk.Connection, error) { return w, nil }
func (w *sdkWire) SessionID() string                               { return "" }
func (w *sdkWire) Close() error                                    { w.once.Do(func() { close(w.done) }); return nil }
func (w *sdkWire) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-w.done:
		return nil, io.EOF
	case m := <-w.replies:
		return m, nil
	}
}
func (w *sdkWire) Write(ctx context.Context, m jsonrpc.Message) error {
	b, e := jsonrpc.EncodeMessage(m)
	if e != nil {
		return errCatalog
	}
	var q message
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if decoder.Decode(&q) != nil {
		return errCatalog
	}
	switch q.Method {
	case "notifications/initialized", "initialize", "tools/list", "tools/call":
	default:
		return errCatalog
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	reply, e := w.exchange(q)
	if e != nil {
		return e
	}
	if q.ID == 0 {
		return nil
	}
	if reply.ID != q.ID || reply.Version != "2.0" || reply.Error != nil || reply.Method != "" || len(reply.Result) == 0 {
		return errCatalog
	}
	if _, e := readJSONValue(json.NewDecoder(bytes.NewReader(reply.Result))); e != nil {
		return errCatalog
	}
	w.last = reply.Result
	b, e = json.Marshal(reply)
	if e != nil {
		return errCatalog
	}
	msg, e := jsonrpc.DecodeMessage(b)
	if e != nil {
		return errCatalog
	}
	select {
	case w.replies <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-w.done:
		return io.EOF
	}
}

type upstream struct {
	session *sdk.ClientSession
	wire    *sdkWire
	ctx     context.Context
}

func (s *mcpServer) connect(ctx context.Context) (*upstream, func(), error) {
	exchange, cleanup, e := s.rawConnect(ctx)
	if e != nil {
		return nil, nil, e
	}
	wire := &sdkWire{exchange: exchange, replies: make(chan jsonrpc.Message, 1), done: make(chan struct{})}
	client := sdk.NewClient(&sdk.Implementation{Name: "AgentBound", Version: version}, nil)
	session, e := client.Connect(ctx, wire, nil)
	if e != nil {
		cleanup()
		return nil, nil, errCatalog
	}
	close := func() { session.Close(); cleanup() }
	hello := session.InitializeResult()
	if hello == nil || hello.ProtocolVersion != protocolVersion || hello.ServerInfo == nil || hello.ServerInfo.Name != s.Name || hello.Capabilities == nil || hello.Capabilities.Tools == nil {
		close()
		return nil, nil, errCatalog
	}
	return &upstream{session, wire, ctx}, close, nil
}
func (x *upstream) raw() json.RawMessage {
	x.wire.mu.Lock()
	defer x.wire.mu.Unlock()
	return x.wire.last
}
func (s *mcpServer) discover(x *upstream) (map[string]json.RawMessage, error) {
	tools := map[string]json.RawMessage{}
	params := &sdk.ListToolsParams{}
	for range 16 {
		page, e := x.session.ListTools(x.ctx, params)
		var listing struct{ Tools []json.RawMessage }
		if e != nil || page == nil || json.Unmarshal(x.raw(), &listing) != nil || listing.Tools == nil {
			return nil, errCatalog
		}
		for _, raw := range listing.Tools {
			if s.transport != nil && bytes.Contains(raw, []byte(s.transport.token)) {
				return nil, errCatalog
			}
			var item struct{ Name string }
			if json.Unmarshal(raw, &item) != nil || item.Name == "" || tools[item.Name] != nil {
				return nil, errCatalog
			}
			tools[item.Name] = raw
		}
		if page.NextCursor == "" {
			return tools, nil
		}
		params.Cursor = page.NextCursor
	}
	return nil, errCatalog
}
func (x *upstream) call(name string, args map[string]any, operation string) (json.RawMessage, error) {
	p := &sdk.CallToolParams{Name: name, Arguments: args}
	if operation != "" {
		p.Meta = sdk.Meta{"agentbound/operation": operation}
	}
	result, e := x.session.CallTool(x.ctx, p)
	if e != nil || result == nil || result.IsError || len(result.Content) == 0 {
		return nil, errCatalog
	}
	raw := x.raw()
	if len(raw) > 32768 {
		return nil, errCatalog
	}
	var envelope struct {
		Content []struct {
			Type string
			Text *string
		}
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, errCatalog
	}
	for _, item := range envelope.Content {
		if item.Type != "text" || item.Text == nil {
			return nil, errCatalog
		}
	}
	return raw, nil
}
