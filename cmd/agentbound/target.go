package main

import (
	"net/mail"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

// This normalized record is used by policy, review and dispatch. Service
// credentials never form part of the record presented to a reviewer.
type target struct {
	Tenant      string   `json:"tenant"`
	Owner       string   `json:"owner"`
	Purpose     string   `json:"purpose"`
	Repository  string   `json:"repository,omitempty"`
	Branch      string   `json:"target_branch,omitempty"`
	Revision    string   `json:"target_revision,omitempty"`
	Environment string   `json:"environment,omitempty"`
	Record      string   `json:"record,omitempty"`
	Recipients  []string `json:"recipients,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	Contract    string   `json:"contract,omitempty"`
}

func (c *connector) matches(d delegation) bool {
	return d.User == c.Owner && d.Tenant == c.Tenant && d.Task == c.Purpose
}
func (c *connector) normalize(u *url.URL) bool {
	if c.Tenant == "" || c.Owner == "" || c.Purpose == "" || u.RawPath != "" || path.Clean(u.Path) != u.Path || strings.ContainsAny(u.Path, "\\\r\n") {
		return false
	}
	if c.Kind == "graph_send" {
		if c.Recipient != "" {
			if len(c.Recipients) > 0 {
				return false
			}
			c.Recipients = []string{c.Recipient}
		}
		if len(c.Recipients) == 0 || len(c.Recipients) > 50 || len(c.Domains) == 0 {
			return false
		}
		slices.Sort(c.Recipients)
		for i, r := range c.Recipients {
			a, e := mail.ParseAddress(r)
			_, domain, found := strings.Cut(r, "@")
			if e != nil || a.Address != r || !found || !slices.Contains(c.Domains, strings.ToLower(domain)) || i > 0 && r == c.Recipients[i-1] {
				return false
			}
		}
	} else if len(c.Recipients) > 0 || len(c.Domains) > 0 {
		return false
	}
	if strings.HasPrefix(c.Kind, "github_") {
		parts := strings.Split(c.Repository, "/")
		if len(parts) != 2 || !profileName.MatchString(parts[0]) || !profileName.MatchString(parts[1]) {
			return false
		}
		prefix := "/repos/" + c.Repository + "/"
		if !strings.HasPrefix(u.Path, prefix) {
			return false
		}
		route := strings.TrimPrefix(u.Path, prefix)
		switch c.Kind {
		case "github_read":
			return strings.HasPrefix(route, "contents/") || strings.HasPrefix(route, "pulls/")
		case "github_issue":
			return route == "issues"
		case "github_merge":
			number, e := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(route, "pulls/"), "/merge"))
			return e == nil && number > 0 && route == "pulls/"+strconv.Itoa(number)+"/merge" && profileName.MatchString(c.Branch) && isHexSize(c.Revision, 20) && c.Contract == "conditional-v1" && !strings.EqualFold(u.Hostname(), "api.github.com")
		}
	}
	if c.Kind == "postgrest_view" || c.Kind == "record_delete" || c.Kind == "cloud_change" {
		if !profileName.MatchString(c.Record) || path.Base(u.Path) != c.Record {
			return false
		}
		if c.Kind != "postgrest_view" && (!profileName.MatchString(c.Revision) || c.Contract != "conditional-v1") {
			return false
		}
		if c.Kind == "cloud_change" && !profileName.MatchString(c.Environment) {
			return false
		}
	}
	return true
}
