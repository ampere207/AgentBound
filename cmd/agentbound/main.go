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
	Params   map[string]any `json:"params,omitzero"`
	Task     string         `json:"task,omitempty"`
	Resource string         `json:"resource"`
	Inputs   []string       `json:"inputs,omitempty"`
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
	ApprovalID     string          `json:"approval_id,omitempty"`
}

func invokeTool(auth verifier, rules policy, approvals *approvalService, audit *auditStore, pin string, execute func(context.Context, delegation, proposal) (json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		a, auditErr := startAudit(audit, w, "invoke")
		write := func(status int, d decision) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(d)
		}
		if auditErr != nil {
			write(http.StatusServiceUnavailable, decision{Decision: "deny", Reason: "audit_unavailable"})
			return
		}
		var owned *history
		respond := func(status int, d decision) {
			if owned != nil && owned.finish(a.event.RequestID) != nil {
				write(503, decision{Decision: "deny", Reason: "history_unavailable"})
				return
			}

			if !a.record(r.Context(), "outcome", status, d) {
				write(http.StatusServiceUnavailable, decision{Decision: "deny", Reason: "audit_outcome_unavailable"})
				return
			}
			write(status, d)
		}
		claims, err := auth.authenticate(r, time.Now())
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			respond(http.StatusUnauthorized, decision{Decision: "deny", Reason: "invalid_delegation"})
			return
		}
		if a != nil {
			a.event.Issuer, a.event.Agent, a.event.User, a.event.Session = claims.Issuer, claims.Agent, claims.User, claims.Session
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
		approvalIDs := r.Header.Values("X-AgentBound-Approval")
		a.bind(claims, p, pin, approvalIDs)
		budget := 3 * time.Second
		if p.Tool == "flow_model" && p.Arguments.Resource == "model/agent" {
			budget = 90 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		if a != nil {
			req := p
			req.Arguments.Task = ""
			v := &evidence{Issuer: auth.issuer, RequestID: a.event.RequestID, At: time.Now(), Module: policyModule, Claims: claims, Session: sessions[0], Request: req, Registered: auth.registration != "", Connector: rules.connectors[p.Arguments.Resource]}
			if server, name := rules.proxy.resolve(p.Arguments.Resource); server != nil {
				v.Pin = server.Pins[name]
				v.Write = server.isWrite(name)
			}
			if len(approvalIDs) == 1 && isHexSize(approvalIDs[0], 16) {
				v.OperationID = approvalIDs[0]
			}
			a.facts = v
			ctx = context.WithValue(ctx, replayKey{}, v)
		}
		started := time.Now()
		evaluated, err := rules.evaluate(ctx, claims, sessions[0], p)
		elapsed := time.Since(started)
		observePolicy(ctx, elapsed, evaluated.Decision)
		if a != nil && err == nil {
			a.facts.Revision = evaluated.PolicyRevision
			a.event.PolicyUS = max(1, elapsed.Microseconds())
			a.event.SessionMatch = claims.Session == sessions[0]
			for _, s := range claims.Scopes {
				if s.Tool == p.Tool && s.Resource == p.Arguments.Resource {
					a.event.Scoped = true
					if p.Tool == "mcp_call" {
						a.event.Resource = s.Resource
						if server, _ := rules.proxy.resolve(s.Resource); server != nil {
							a.event.ToolRevision = server.identity()
						}
					}
				}
			}
			if c := rules.connectors[p.Arguments.Resource]; c != nil {
				a.event.Resource = p.Arguments.Resource
				a.event.ToolRevision = c.revision
			}
			a.event.Gate = evaluated.Decision
		}
		if err != nil {
			respond(http.StatusServiceUnavailable, decision{Decision: "deny", Reason: "policy_unavailable", PolicyRevision: policyRevision})
			return
		}
		if evaluated.Decision != "deny" && rules.accessPath != "" {
			h := sessionHistory(ctx)
			if h != nil {
				if h.Owner != ownerKey(claims) {
					respond(403, decision{Decision: "deny", Reason: "owner_changed"})
					return
				}
			} else if a != nil {
				h, err = beginHistory(ctx, a, claims, evaluated)
				if err != nil {
					respond(403, decision{Decision: "deny", Reason: "history_unavailable"})
					return
				}
				owned = h
				ctx = context.WithValue(ctx, historyKey{}, h)
			}
			if h != nil {
				a.event.Generation = h.Generation
				a.event.Previous = h.Head
				if owned == nil {
					a.event.Parent = h.Root
				}
			}
			sensitive := p.Tool == "flow_deliver" && p.Arguments.Resource != "sink/internal" || p.Tool == "flow_transfer" || evaluated.Decision == "require_approval"
			if sensitive && (h == nil || !claims.Attested) {
				respond(403, decision{Decision: "deny", Reason: "unattested_decision"})
				return
			}
			if h != nil && (p.Tool == "mcp_call" || p.Tool == "fixture_read") && (h.Level > public || h.Trust < trusted) && !isNested(ctx) {
				respond(403, decision{Decision: "deny", Reason: "unverified_tool_selection"})
				return
			}
		}
		if rules.accessPath != "" {
			ctx = context.WithValue(ctx, recheckKey{}, func() bool {
				now, e := auth.authenticate(r, time.Now())
				if e != nil || digestOf(now) != digestOf(claims) {
					return false
				}
				fresh, e := rules.evaluate(context.WithValue(ctx, replayKey{}, (*evidence)(nil)), now, sessions[0], p)
				return e == nil && fresh.Decision == evaluated.Decision && fresh.PolicyRevision == evaluated.PolicyRevision
			})
		}
		attempt := func() bool {
			if !a.record(r.Context(), "attempt", 0, evaluated) {
				respond(http.StatusServiceUnavailable, decision{Decision: "deny", Reason: "audit_unavailable"})
				return false
			}
			return true
		}
		if evaluated.Decision == "require_approval" {
			if !attempt() {
				return
			}
			status, outcome := approvals.invoke(ctx, claims, p, approvalIDs, evaluated)
			respond(status, outcome)
			return
		}
		if evaluated.Decision != "allow" {
			respond(http.StatusForbidden, evaluated)
			return
		}
		if len(approvalIDs) != 0 {
			respond(http.StatusBadRequest, decision{Decision: "deny", Reason: "approval_not_applicable", PolicyRevision: evaluated.PolicyRevision})
			return
		}
		if !attempt() {
			return
		}
		if !recheck(ctx) {
			respond(403, decision{Decision: "deny", Reason: "authority_changed"})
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
				"params": func() error {
					var raw json.RawMessage
					if e := d.Decode(&raw); e != nil {
						return e
					}
					return strictDecode(raw, &p.Arguments.Params)
				},
				"task":   func() error { return d.Decode(&p.Arguments.Task) },
				"inputs": func() error { return d.Decode(&p.Arguments.Inputs) },
			})
		},
	})
	if err != nil {
		return p, err
	}
	if (p.Tool == "mcp_call") != (p.Arguments.Params != nil) || (p.Tool == "mcp_call" && len(p.Arguments.Inputs) != 0) {
		return p, errToolArguments
	}
	if _, err := d.Token(); err != io.EOF || p.Tool == "" || p.Arguments.Resource == "" || (p.Arguments.Task != "" && p.Tool != "flow_ingest" && (p.Tool != "flow_model" || p.Arguments.Resource != "model/agent")) {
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

const version = "0.2.0"

func listenAddress(fallback string) string {
	if addr := os.Getenv("AGENTBOUND_LISTEN"); addr != "" {
		return addr
	}
	return fallback
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "replay" {
		if err := offline(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "reconcile" {
		db, e := openAudit(os.Getenv("AGENTBOUND_APPROVAL_DATABASE_URL"), nil)
		if e != nil || os.Getenv("AGENTBOUND_APPROVAL_DATABASE_URL") == "" {
			log.Fatal("approval database required")
		}
		if e = (approvalStore{db.db}).reconcile(context.Background(), os.Args[2], os.Getenv("AGENTBOUND_EVIDENCE_URL"), os.Getenv("AGENTBOUND_EVIDENCE_TOKEN"), evidenceClient()); e != nil {
			log.Fatal("no matching independent receipt")
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "issue" {
		token, e := issueRegistered(os.Args[2])
		if e != nil {
			log.Fatal("cannot issue registered grant")
		}
		fmt.Println(token)
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "mcp-reapprove" {
		proxy, e := loadProxy(os.Getenv("AGENTBOUND_MCP_REGISTRY"))
		if e != nil {
			log.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if e = proxy.reapprove(ctx, os.Args[2], os.Args[3]); e != nil {
			log.Fatal(e)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "mcp-fixture" {
		token := os.Getenv("AGENTBOUND_MCP_HTTP_TOKEN")
		if !isHexSize(token, 32) {
			log.Fatal("set AGENTBOUND_MCP_HTTP_TOKEN to 32 random bytes in hex")
		}
		srv := &http.Server{Addr: listenAddress("127.0.0.1:8082"), Handler: httpFixture(token),
			ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}
	if len(os.Args) > 1 && os.Args[1] == "graph" {
		if err := runRiskGraph(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--version":
			fmt.Println(version)
			return
		case "ready":
			if err := checkReadiness(listenAddress("127.0.0.1:8080")); err != nil {
				log.Fatal(err)
			}
			return
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		if auditDSN() == "" {
			log.Fatal("set AGENTBOUND_AUDIT_DATABASE_URL")
		}
		if err := runAuditCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "reviewed-sink" {
		token := os.Getenv("AGENTBOUND_SINK_TOKEN")
		if !isHexSize(token, 32) {
			log.Fatal("set AGENTBOUND_SINK_TOKEN to 32 random bytes in hex")
		}
		addr := listenAddress("127.0.0.1:8081")
		mux := http.NewServeMux()
		mux.Handle("POST /deliver", &reviewedSink{token: token})
		srv := &http.Server{Addr: addr, Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}
	if (len(os.Args) == 2 || len(os.Args) == 3) && os.Args[1] == "tool-pin" {
		name := "fixture_read"
		if len(os.Args) == 3 {
			name = os.Args[2]
		}
		definition, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
		if err != nil || len(definition) > 65536 {
			log.Fatal("could not read tool definition within size limit")
		}
		pin, schema, err := toolDefinition(definition, name)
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
		log.Fatal("usage: agentbound [--version|ready|tool-pin|reviewed-sink|mcp-fixture|audit|graph]")
	}
	executable, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	addr := listenAddress("127.0.0.1:8080")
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
	transport, err := newHTTPMCP(os.Getenv("AGENTBOUND_MCP_HTTP_URL"), os.Getenv("AGENTBOUND_MCP_HTTP_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	if transport != nil && !validMCPCredential(transport.token, os.Getenv("AGENTBOUND_DELEGATION_KEY"),
		os.Getenv("AGENTBOUND_REVIEWER_TOKEN"), os.Getenv("AGENTBOUND_SINK_TOKEN")) {
		log.Fatal("use a distinct MCP HTTP credential")
	}
	remote, err := configureIntrospection()
	if err != nil {
		log.Fatal(err)
	}
	if remote != nil && rules.accessPath == "" {
		log.Fatal("OAuth requires AGENTBOUND_ACCESS_POLICY")
	}
	auth := verifier{issuer: issuer, key: key, remote: remote, ring: os.Getenv("AGENTBOUND_KEY_RING"), registration: rules.accessPath}
	if auth.ring != "" {
		if _, e := loadRing(auth.ring); e != nil {
			log.Fatal("invalid delegation key ring")
		}
	}
	if auth.registration != "" && auth.ring == "" && remote == nil {
		log.Fatal("managed JWT requires AGENTBOUND_KEY_RING")
	}
	flows := newFlowRuntime()
	flows.accessPath = rules.accessPath
	flows.connectors = rules.connectors
	var sharedArtifacts *redisArtifacts
	if address := os.Getenv("AGENTBOUND_ARTIFACT_REDIS_URL"); address != "" {
		sharedArtifacts, err = newRedisArtifacts(address, key)
		if err != nil {
			log.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = sharedArtifacts.ping(ctx)
		cancel()
		if err != nil {
			log.Fatal("could not connect to artifact Redis")
		}
		flows.artifacts = sharedArtifacts
	}
	approvals, err := configureApprovals(flows)
	if err != nil {
		log.Fatal(err)
	}
	var audit *auditStore
	if dsn := auditDSN(); dsn != "" {
		audit, err = openAudit(dsn, key)
		if err != nil {
			log.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		audit.cache = sharedArtifacts
		err = audit.init(ctx)
		cancel()
		if err != nil {
			log.Fatal("could not initialize audit database")
		}
	}
	flows.inference, err = configuredInference(rules)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	var checks []func(context.Context) error
	if len(rules.connectors) > 0 {
		if audit == nil || rules.connectors.ready(context.Background()) != nil {
			log.Fatal("connectors require PostgreSQL audit and protected credential files")
		}
		for alias, c := range rules.connectors {
			c.audit = audit
			c.alias = alias
			if c.write() && approvals == nil {
				log.Fatal("connector writes require approvals")
			}
		}
		checks = append(checks, dependency("credentials", rules.connectors.ready))
	}
	if rules.accessPath != "" {
		checks = append(checks, dependency("policy", func(context.Context) error { _, e := readAccess(rules.accessPath); return e }))
	}
	if sharedArtifacts != nil {
		checks = append(checks, dependency("redis", sharedArtifacts.ping))
	}
	if approvals != nil {
		checks = append(checks, dependency("approvals", approvals.store.db.PingContext))
	}
	if audit != nil {
		checks = append(checks, dependency("audit", audit.db.PingContext))
	}
	mux.HandleFunc("GET /readyz", readiness(checks...))
	if approvals != nil {
		mux.HandleFunc("GET /v1/approvals/{id}", auditReview(audit, approvals))
		mux.HandleFunc("POST /v1/approvals/{id}", auditReview(audit, approvals))
	}
	proxy, err := loadProxy(os.Getenv("AGENTBOUND_MCP_REGISTRY"))
	if err != nil {
		log.Fatal(err)
	}
	if proxy != nil {
		proxy.audit = audit
		rules.proxy = proxy
		flows.proxy = proxy
		if flows.inference != nil {
			flows.inference.policy.proxy = proxy
		}
		for _, server := range proxy.Servers {
			if !server.ReadOnly && (len(server.Writes) != len(server.Pins) || approvals == nil) {
				log.Fatal("classify MCP server as read-only or require review for every tool")
			}
		}
	}
	if (proxy != nil || flows.inference != nil || rules.accessPath != "") && (audit == nil || rules.accessPath == "") {
		log.Fatal("managed tools and inference require access policy and audit PostgreSQL")
	}
	invoke := invokeTool(auth, rules, approvals, audit, registry.pin, func(ctx context.Context, claims delegation, p proposal) (json.RawMessage, error) {
		if len(claims.Context) > 0 && (p.Tool == "mcp_call" || p.Tool == "fixture_read") {
			return nil, errProvenance
		}
		if p.Tool == "mcp_call" {
			return flows.captureMCP(ctx, claims, proxy, p.Arguments)
		}
		if p.Tool != "fixture_read" {
			return flows.execute(ctx, claims, p)
		}
		if len(p.Arguments.Inputs) != 0 {
			return nil, errFlowInput
		}
		if transport != nil {
			return transport.execute(ctx, registry, p)
		}
		return executeFixture(ctx, executable, registry, p)
	})
	mux.HandleFunc("POST /v1/invoke", func(w http.ResponseWriter, r *http.Request) {
		inner := &agentInvocation{connectors: rules.connectors, proxy: proxy, request: r, invoke: invoke}
		invoke(w, r.WithContext(context.WithValue(r.Context(), invocationKey{}, inner)))
	})
	if proxy != nil {
		mux.HandleFunc("POST /mcp", proxy.handler(auth, rules, invoke))
	}
	if err := registerOps(mux, audit, approvals, proxy, rules); err != nil {
		log.Fatal(err)
	}
	handler, err := telemetry(mux)
	if err != nil {
		log.Fatal("telemetry configuration failed")
	}
	srv := &http.Server{Addr: addr, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("AgentBound listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
