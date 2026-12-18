package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"
)

type arguments struct {
	Resource string   `json:"resource"`
	Inputs   []string `json:"inputs,omitempty"`
}

type proposal struct {
	Tool      string    `json:"tool"`
	Arguments arguments `json:"arguments"`
}

type decision struct {
	Decision       string          `json:"decision"`
	Reason         string          `json:"reason"`
	Result         json.RawMessage `json:"result,omitempty"`
	PolicyRevision string          `json:"policy_revision,omitempty"`
}

func invokeTool(auth verifier, rules policy, execute func(context.Context, delegation, proposal) (json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		respond := func(status int, d decision) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(d)
		}
		claims, err := auth.authenticate(r, time.Now())
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			respond(http.StatusUnauthorized, decision{Decision: "deny", Reason: "invalid_delegation"})
			return
		}
		sessions := r.Header.Values("X-AgentBound-Session")
		if len(sessions) != 1 || strings.TrimSpace(sessions[0]) == "" {
			respond(http.StatusBadRequest, decision{Decision: "deny", Reason: "invalid_session"})
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			respond(http.StatusUnsupportedMediaType, decision{Decision: "deny", Reason: "expected_json"})
			return
		}
		body := http.MaxBytesReader(w, r.Body, 4096)
		p, err := readProposal(json.NewDecoder(body))
		if err != nil {
			respond(http.StatusBadRequest, decision{Decision: "deny", Reason: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		evaluated, err := rules.evaluate(ctx, claims, sessions[0], p)
		if err != nil {
			respond(http.StatusServiceUnavailable, decision{Decision: "deny", Reason: "policy_unavailable", PolicyRevision: policyRevision})
			return
		}
		if evaluated.Decision != "allow" {
			respond(http.StatusForbidden, evaluated)
			return
		}
		result, err := execute(ctx, claims, p)
		var flowErr *flowDenial
		if errors.As(err, &flowErr) {
			evaluated.Decision = "deny"
			evaluated.Reason = flowErr.reason
			respond(flowErr.status, evaluated)
			return
		}
		if errors.Is(err, errToolQuarantined) || errors.Is(err, errToolArguments) {
			evaluated.Decision = "deny"
			if errors.Is(err, errToolQuarantined) {
				evaluated.Reason = "tool_quarantined"
				respond(http.StatusConflict, evaluated)
			} else {
				evaluated.Reason = "tool_schema_mismatch"
				respond(http.StatusBadRequest, evaluated)
			}
			return
		}
		if err != nil {
			evaluated.Reason = "execution_failed"
			respond(http.StatusBadGateway, evaluated)
			return
		}
		evaluated.Result = result
		respond(http.StatusOK, evaluated)
	}
}

// The proposal schema permits exactly these fields, each occurring once.
func readProposal(d *json.Decoder) (proposal, error) {
	var p proposal
	err := readObject(d, map[string]func() error{
		"tool": func() error { return d.Decode(&p.Tool) },
		"arguments": func() error {
			return readObject(d, map[string]func() error{
				"resource": func() error { return d.Decode(&p.Arguments.Resource) },
				"inputs":   func() error { return d.Decode(&p.Arguments.Inputs) },
			})
		},
	})
	if err != nil {
		return p, err
	}
	if _, err := d.Token(); err != io.EOF || p.Tool == "" || p.Arguments.Resource == "" {
		return p, errors.New("invalid proposal")
	}
	return p, nil
}

func readObject(d *json.Decoder, fields map[string]func() error) error {
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("expected object")
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || fields[name] == nil {
			return errors.New("unexpected or duplicate field")
		}
		if err := fields[name](); err != nil {
			return err
		}
		delete(fields, name)
	}
	_, err := d.Token()
	return err
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "tool-pin" {
		definition, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
		if err != nil || len(definition) > 65536 {
			log.Fatal("could not read tool definition within size limit")
		}
		pin, schema, err := toolDefinition(definition, "fixture_read")
		if err != nil {
			log.Fatal(err)
		}
		if _, err := compileToolSchema(schema); err != nil {
			log.Fatal(err)
		}
		fmt.Println(pin)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "fixture" {
		if err := serveFixture(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("usage: agentbound [tool-pin]")
	}
	executable, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("AGENTBOUND_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	key, err := hex.DecodeString(os.Getenv("AGENTBOUND_DELEGATION_KEY"))
	issuer := os.Getenv("AGENTBOUND_ISSUER")
	if err != nil || len(key) < 32 || strings.TrimSpace(issuer) == "" {
		log.Fatal("set AGENTBOUND_ISSUER and AGENTBOUND_DELEGATION_KEY (at least 32 random bytes in hex)")
	}
	rules, err := newPolicy(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	registry, err := newToolRegistry(os.Getenv("AGENTBOUND_TOOL_PIN"))
	if err != nil {
		log.Fatal(err)
	}
	auth := verifier{issuer: issuer, key: key}
	flows := newFlowRuntime()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/invoke", invokeTool(auth, rules, func(ctx context.Context, claims delegation, p proposal) (json.RawMessage, error) {
		if p.Tool != "fixture_read" {
			return flows.execute(ctx, claims, p)
		}
		if len(p.Arguments.Inputs) != 0 {
			return nil, errFlowInput
		}
		return executeFixture(ctx, executable, registry, p)
	}))
	srv := &http.Server{Addr: addr, Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("AgentBound listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
