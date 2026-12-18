package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"
)

const protocolVersion = "2025-11-25"
const fixtureInit = `{"protocolVersion":"` + protocolVersion + `","capabilities":{"tools":{}},"serverInfo":{"name":"agentbound-fixture","version":"` + version + `"}}`
const fixtureTool = `{"description":"Read the synthetic welcome fixture.","inputSchema":{"additionalProperties":false,"properties":{"resource":{"enum":["public/welcome"],"type":"string"}},"required":["resource"],"type":"object"},"name":"fixture_read"}`

type message struct {
	Version string          `json:"jsonrpc"`
	ID      int             `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func executeFixture(ctx context.Context, executable string, registry *toolRegistry, p proposal) (json.RawMessage, error) {
	cmd := exec.CommandContext(ctx, executable, "fixture")
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	out := json.NewEncoder(input)
	in := bufio.NewScanner(output)
	return executeMCP(ctx, registry, p, func(req message) (message, error) {
		if err := out.Encode(req); err != nil {
			return message{}, err
		}
		if req.ID == 0 {
			return message{}, nil
		}
		var reply message
		if !in.Scan() || json.Unmarshal(in.Bytes(), &reply) != nil {
			return message{}, errors.New("invalid stdio MCP response")
		}
		return reply, nil
	})
}

func executeMCP(ctx context.Context, registry *toolRegistry, p proposal, exchange func(message) (message, error)) (json.RawMessage, error) {
	call := func(id int, method string, params any) (json.RawMessage, error) {
		reply, err := exchange(message{Version: "2.0", ID: id, Method: method, Params: params})
		if err != nil {
			return nil, err
		}
		if reply.Version != "2.0" || reply.ID != id || reply.Method != "" || reply.Error != nil || len(reply.Result) == 0 {
			return nil, errors.New("invalid MCP response")
		}
		return reply.Result, nil
	}
	init, err := call(1, "initialize", map[string]any{
		"protocolVersion": protocolVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "AgentBound", "version": version},
	})
	if err != nil {
		return nil, err
	}
	var negotiated struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
		Capabilities struct {
			Tools *struct{} `json:"tools"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(init, &negotiated) != nil || negotiated.ProtocolVersion != protocolVersion ||
		negotiated.ServerInfo.Name != "agentbound-fixture" || negotiated.Capabilities.Tools == nil {
		return nil, errors.New("unsupported fixture protocol")
	}
	if _, err := exchange(message{Version: "2.0", Method: "notifications/initialized"}); err != nil {
		return nil, err
	}
	return callRegisteredTool(ctx, registry, call, p)
}

func callRegisteredTool(ctx context.Context, registry *toolRegistry, call func(int, string, any) (json.RawMessage, error), p proposal) (json.RawMessage, error) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if registry.quarantined {
		return nil, errToolQuarantined
	}
	listing, err := call(2, "tools/list", nil)
	if err != nil {
		return nil, err
	}
	args := map[string]any{"resource": p.Arguments.Resource}
	if err := registry.verify(listing, p.Tool, args); err != nil {
		return nil, err
	}
	return call(3, "tools/call", map[string]any{"name": p.Tool, "arguments": args})
}

func serveFixture(reader io.Reader, writer io.Writer) error {
	in, out := bufio.NewScanner(reader), json.NewEncoder(writer)
	initialized := false
	invocations := 0
	for in.Scan() {
		var req struct {
			Version string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			return err
		}
		if req.Version != "2.0" {
			return errors.New("unsupported JSON-RPC version")
		}
		reply := message{Version: "2.0", ID: req.ID}
		switch req.Method {
		case "initialize":
			reply.Result = json.RawMessage(fixtureInit)
		case "notifications/initialized":
			initialized = true
			continue
		case "tools/list":
			reply.Result = json.RawMessage(`{"tools":[` + fixtureTool + `]}`)
		case "tools/call":
			var params struct {
				Name      string    `json:"name"`
				Arguments arguments `json:"arguments"`
			}
			if !initialized || json.Unmarshal(req.Params, &params) != nil || params.Name != "fixture_read" {
				reply.Error = &rpcError{Code: -32602, Message: "invalid tool call"}
				break
			}
			invocations++
			reply.Result = fixtureOutput(invocations)
		default:
			reply.Error = &rpcError{Code: -32601, Message: "unknown method"}
		}
		if req.ID != 0 {
			if err := out.Encode(reply); err != nil {
				return err
			}
		}
	}
	return in.Err()
}

func fixtureOutput(invocations int) json.RawMessage {
	result, _ := json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": "Synthetic fixture result"}},
		"structuredContent": map[string]int{"invocations": invocations},
	})
	return result
}
