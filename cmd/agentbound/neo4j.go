package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

var neo4jErrorCode = regexp.MustCompile(`^Neo\.[A-Za-z.]{1,120}$`)

type graphClient struct {
	endpoint string
	password string
	client   *http.Client
}

func newGraphClient(address, password string) (graphClient, error) {
	if address == "" {
		address = "http://127.0.0.1:7474"
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || password == "" {
		return graphClient{}, errors.New("set a valid Neo4j URL and AGENTBOUND_NEO4J_PASSWORD")
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return graphClient{}, errors.New("Neo4j requires HTTPS outside loopback")
	}
	u.Path = "/db/neo4j/query/v2"
	u.RawPath = ""
	return graphClient{
		endpoint: u.String(), password: password,
		client: &http.Client{
			Timeout: 10 * time.Second, Transport: &http.Transport{},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (g graphClient) query(ctx context.Context, statement string, values map[string]any) ([][]json.RawMessage, error) {
	payload, err := json.Marshal(map[string]any{"statement": statement, "parameters": values})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.SetBasicAuth("neo4j", g.password)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := g.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return nil, fmt.Errorf("Neo4j returned HTTP %d", response.StatusCode)
	}
	const maxResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errors.New("could not read Neo4j response within size limit")
	}
	var reply struct {
		Data *struct {
			Values [][]json.RawMessage `json:"values"`
		} `json:"data"`
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return nil, errors.New("invalid Neo4j response")
	}
	if len(reply.Errors) > 0 {
		if code := reply.Errors[0].Code; neo4jErrorCode.MatchString(code) {
			return nil, fmt.Errorf("Neo4j query failed (%s)", code)
		}
		return nil, errors.New("Neo4j query failed")
	}
	if reply.Data == nil {
		return nil, errors.New("Neo4j response lacks query data")
	}
	return reply.Data.Values, nil
}
