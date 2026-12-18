package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const defaultFixturePin = "f692fdb7a886522780203e825e0ff6c61a23be96511bcc59b48bef556ec6b08d"

var (
	errToolQuarantined = errors.New("MCP tool quarantined")
	errToolArguments   = errors.New("arguments do not match MCP schema")
)

type toolRegistry struct {
	pin         string
	schema      *jsonschema.Schema
	mu          sync.Mutex
	quarantined bool
}

func newToolRegistry(pin string) (*toolRegistry, error) {
	if pin == "" {
		pin = defaultFixturePin
	}
	decoded, err := hex.DecodeString(pin)
	if err != nil || len(decoded) != sha256.Size {
		return nil, errors.New("MCP tool pin must be a SHA-256 digest in hex")
	}
	return &toolRegistry{pin: hex.EncodeToString(decoded)}, nil
}

func (r *toolRegistry) verify(listing json.RawMessage, tool string, args map[string]any) error {
	var catalog struct {
		Tools      []json.RawMessage `json:"tools"`
		NextCursor string            `json:"nextCursor"`
	}
	if err := json.Unmarshal(listing, &catalog); err != nil ||
		len(catalog.Tools) != 1 || catalog.NextCursor != "" {
		r.quarantined = true
		return errToolQuarantined
	}
	fingerprint, schema, err := toolDefinition(catalog.Tools[0], tool)
	if err != nil || fingerprint != r.pin {
		r.quarantined = true
		return errToolQuarantined
	}
	if r.schema == nil {
		r.schema, err = compileToolSchema(schema)
		if err != nil {
			r.quarantined = true
			return errToolQuarantined
		}
	}
	if err := r.schema.Validate(args); err != nil {
		return errToolArguments
	}
	return nil
}

type offlineSchemaLoader struct{}

func (offlineSchemaLoader) Load(string) (any, error) {
	return nil, errors.New("external schema loading is disabled")
}

func compileToolSchema(document map[string]any) (*jsonschema.Schema, error) {
	const id = "https://agentbound.invalid/tool-schema"
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(offlineSchemaLoader{})
	if err := compiler.AddResource(id, document); err != nil {
		return nil, err
	}
	return compiler.Compile(id)
}

func toolDefinition(raw json.RawMessage, expectedName string) (string, map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := readJSONValue(d)
	definition, ok := value.(map[string]any)
	if err != nil || !ok || definition["name"] != expectedName {
		return "", nil, errors.New("invalid MCP tool definition")
	}
	if _, err := d.Token(); err != io.EOF {
		return "", nil, errors.New("trailing tool definition data")
	}
	schema, ok := definition["inputSchema"].(map[string]any)
	if !ok || schema["type"] != "object" {
		return "", nil, errors.New("invalid MCP input schema")
	}
	canonical, err := json.Marshal(definition)
	if err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), schema, nil
}

func readJSONValue(d *json.Decoder) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		value := map[string]any{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			name := key.(string) // The decoder only emits strings for object keys.
			if _, exists := value[name]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			value[name], err = readJSONValue(d)
			if err != nil {
				return nil, err
			}
		}
		_, err := d.Token()
		return value, err
	case json.Delim('['):
		value := []any{}
		for d.More() {
			item, err := readJSONValue(d)
			if err != nil {
				return nil, err
			}
			value = append(value, item)
		}
		_, err := d.Token()
		return value, err
	default:
		return token, nil
	}
}
