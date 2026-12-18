package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"time"
)

type arguments struct {
	Resource string `json:"resource"`
}

type proposal struct {
	Tool      string    `json:"tool"`
	Arguments arguments `json:"arguments"`
}

type decision struct {
	Decision string          `json:"decision"`
	Reason   string          `json:"reason"`
	Result   json.RawMessage `json:"result,omitempty"`
}

func invokeTool(execute func(context.Context, proposal) (json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		respond := func(status int, d decision) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(d)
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
		if p.Tool != "fixture_read" || p.Arguments.Resource != "public/welcome" {
			respond(http.StatusForbidden, decision{Decision: "deny", Reason: "outside_fixture_policy"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		result, err := execute(ctx, p)
		if err != nil {
			respond(http.StatusBadGateway, decision{Decision: "allow", Reason: "execution_failed"})
			return
		}
		respond(http.StatusOK, decision{Decision: "allow", Reason: "fixture_policy", Result: result})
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
	if len(os.Args) == 2 && os.Args[1] == "fixture" {
		if err := serveFixture(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("usage: agentbound")
	}
	executable, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("AGENTBOUND_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/invoke", invokeTool(func(ctx context.Context, p proposal) (json.RawMessage, error) {
		return executeFixture(ctx, executable, p)
	}))
	srv := &http.Server{Addr: addr, Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("AgentBound listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
