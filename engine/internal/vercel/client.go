// Package vercel is a minimal client for the documented Vercel Firewall REST API.
// Only public, documented endpoints are used:
//
//	GET   /v1/security/firewall/events              (policy-level aggregates, all plans)
//	GET   /v1/security/firewall/config/active       (rules, ip blocks)
//	PATCH /v1/security/firewall/config              (rules.insert/update/remove; write scope only)
//
// See docs/research.md for what each endpoint does and does not expose.
package vercel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
)

const DefaultBaseURL = "https://api.vercel.com"

// TokenSource returns a bearer token. OAuth tokens expire hourly, so callers refresh here.
type TokenSource func(ctx context.Context) (string, error)

type Client struct {
	BaseURL    string
	HTTP       *http.Client
	Token      TokenSource
	TeamID     string
	MaxRetries int
	// Wait pauses between retries; nil = real time. Simulations replace it (simulated clock).
	Wait func(context.Context, time.Duration) error

	calls     atomic.Int64
	throttled atomic.Int64
	remaining atomic.Int64 // last X-RateLimit-Remaining seen, -1 if unknown
	resetUnix atomic.Int64
}

func New(base string, hc *http.Client, tok TokenSource, teamID string) *Client {
	if base == "" {
		base = DefaultBaseURL
	}
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	c := &Client{BaseURL: base, HTTP: hc, Token: tok, TeamID: teamID, MaxRetries: 4}
	c.remaining.Store(-1)
	return c
}

// Stats is exported for metrics and the API-consumption benchmark.
type Stats struct {
	Calls     int64 `json:"calls"`
	Throttled int64 `json:"throttled"`
	Remaining int64 `json:"remaining"`
	ResetUnix int64 `json:"resetUnix"`
}

func (c *Client) Stats() Stats {
	return Stats{c.calls.Load(), c.throttled.Load(), c.remaining.Load(), c.resetUnix.Load()}
}

// APIError never contains the bearer token or request headers.
type APIError struct {
	Status int
	Code   string
	Msg    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("vercel api %d %s: %s", e.Status, e.Code, e.Msg)
}

func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body, out any) error {
	if c.TeamID != "" {
		q.Set("teamId", c.TeamID)
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.Token(ctx)
		if err != nil {
			return fmt.Errorf("token: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path+"?"+q.Encode(), bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "veyl-engine/0.1 (+https://github.com/franciscogfsm/Veyl)")
		c.calls.Add(1)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if attempt < c.MaxRetries && ctx.Err() == nil {
				if werr := c.wait(ctx, backoff(attempt)); werr != nil {
					return werr
				}
				continue
			}
			return err
		}
		c.readRateHeaders(resp.Header)
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if resp.StatusCode == http.StatusTooManyRequests {
				c.throttled.Add(1)
			}
			if attempt < c.MaxRetries {
				wait := backoff(attempt)
				if ra, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && ra > 0 {
					wait = time.Duration(ra) * time.Second
				}
				if werr := c.wait(ctx, wait); werr != nil {
					return werr
				}
				continue
			}
		}
		if resp.StatusCode >= 300 {
			var e struct {
				Error struct{ Code, Message string } `json:"error"`
			}
			_ = json.Unmarshal(data, &e)
			return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Msg: truncate(e.Error.Message, 200)}
		}
		if out == nil || len(data) == 0 {
			return nil
		}
		return json.Unmarshal(data, out)
	}
}

func (c *Client) readRateHeaders(h http.Header) {
	if v, err := strconv.ParseInt(h.Get("X-RateLimit-Remaining"), 10, 64); err == nil {
		c.remaining.Store(v)
	}
	if v, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
		c.resetUnix.Store(v)
	}
}

// RateLimited reports whether the last response said we are nearly out of quota.
func (c *Client) RateLimited(now time.Time) (bool, time.Time) {
	rem, reset := c.remaining.Load(), c.resetUnix.Load()
	if rem >= 0 && rem <= 2 && reset > now.Unix() {
		return true, time.Unix(reset, 0)
	}
	return false, time.Time{}
}

func backoff(attempt int) time.Duration {
	d := time.Duration(1<<attempt) * 500 * time.Millisecond
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // equal jitter
}

func (c *Client) wait(ctx context.Context, d time.Duration) error {
	if c.Wait != nil {
		return c.Wait(ctx, d)
	}
	return sleep(ctx, d)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- Events ----

// ActionRow mirrors one item of GET /v1/security/firewall/events.
type ActionRow struct {
	Action     string  `json:"action"`
	ActionType string  `json:"action_type"`
	Count      FlexInt `json:"count"`
	StartTime  string  `json:"startTime"`
	EndTime    string  `json:"endTime"`
	Host       string  `json:"host"`
	IsActive   bool    `json:"isActive"`
	PublicIP   string  `json:"public_ip"`
	RuleID     string  `json:"ruleId"`
	RuleName   string  `json:"ruleName"`
}

type eventsPage struct {
	Actions    []ActionRow `json:"actions"`
	Pagination struct {
		HasMore bool    `json:"hasMore"`
		Next    *string `json:"next"`
	} `json:"pagination"`
}

// ListEvents fetches every action row whose policy window intersects [since, until],
// following cursors up to maxPages to bound work per poll.
func (c *Client) ListEvents(ctx context.Context, projectID string, since, until time.Time, maxPages int) ([]ActionRow, bool, error) {
	var rows []ActionRow
	cursor := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{}
		q.Set("projectId", projectID)
		q.Set("startTimestamp", strconv.FormatInt(since.UnixMilli(), 10))
		q.Set("endTimestamp", strconv.FormatInt(until.UnixMilli(), 10))
		q.Set("sort", "startTime:asc")
		q.Set("limit", "1000")
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var p eventsPage
		if err := c.do(ctx, http.MethodGet, "/v1/security/firewall/events", q, nil, &p); err != nil {
			return rows, false, err
		}
		rows = append(rows, p.Actions...)
		if p.Pagination.Next == nil || *p.Pagination.Next == "" {
			return rows, false, nil
		}
		cursor = *p.Pagination.Next
	}
	return rows, true, nil // truncated: more pages remain
}

// ---- Config ----

type Condition struct {
	Type  string `json:"type"`
	Op    string `json:"op"`
	Neg   bool   `json:"neg,omitempty"`
	Key   string `json:"key,omitempty"`
	Value any    `json:"value,omitempty"`
}

type ConditionGroup struct {
	Conditions []Condition `json:"conditions"`
}

type Mitigate struct {
	Action         string  `json:"action"`
	ActionDuration *string `json:"actionDuration,omitempty"`
}

type RuleAction struct {
	Mitigate *Mitigate `json:"mitigate,omitempty"`
}

type Rule struct {
	ID             string           `json:"id,omitempty"`
	Name           string           `json:"name"`
	Description    string           `json:"description,omitempty"`
	Active         bool             `json:"active"`
	ConditionGroup []ConditionGroup `json:"conditionGroup"`
	Action         RuleAction       `json:"action"`
}

type IPRule struct {
	ID       string `json:"id,omitempty"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	Notes    string `json:"notes"`
	Action   string `json:"action"`
}

type Config struct {
	ID              string   `json:"id"`
	Version         int64    `json:"version"`
	FirewallEnabled bool     `json:"firewallEnabled"`
	Rules           []Rule   `json:"rules"`
	IPs             []IPRule `json:"ips"`
	BotIDEnabled    bool     `json:"botIdEnabled"`
}

func (c *Client) GetConfig(ctx context.Context, projectID string) (*Config, error) {
	q := url.Values{}
	q.Set("projectId", projectID)
	var cfg Config
	if err := c.do(ctx, http.MethodGet, "/v1/security/firewall/config/active", q, nil, &cfg); err != nil {
		if IsStatus(err, 404) { // a project whose firewall was never configured has no active config yet
			return &Config{}, nil
		}
		return nil, err
	}
	return &cfg, nil
}

// PatchOp is one PATCH /v1/security/firewall/config operation.
type PatchOp struct {
	Action string `json:"action"` // rules.insert | rules.update | rules.remove | ip.insert | ip.remove
	ID     any    `json:"id"`     // null for insert
	Value  any    `json:"value"`
}

func (c *Client) Patch(ctx context.Context, projectID string, op PatchOp) error {
	q := url.Values{}
	q.Set("projectId", projectID)
	return c.do(ctx, http.MethodPatch, "/v1/security/firewall/config", q, op, nil)
}

// FlexInt accepts a JSON number or a numeric string (the schema says number; examples show strings).
type FlexInt int64

func (f *FlexInt) UnmarshalJSON(b []byte) error {
	s := string(bytes.Trim(b, `"`))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	*f = FlexInt(v)
	return nil
}

// ParseTime accepts the formats observed in the events API: RFC3339 or epoch millis as a string.
func ParseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	// The live events API sends "2026-12-07 02:27:59.144": a space, no zone, UTC.
	if t, err := time.Parse("2006-01-02 15:04:05.999999999", s); err == nil {
		return t, true
	}
	if ms, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.UnixMilli(ms).UTC(), true
	}
	return time.Time{}, false
}

// Team is a Vercel team the token can access.
type Team struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// ListTeams returns the teams visible to the token (GET /v2/teams).
func (c *Client) ListTeams(ctx context.Context) ([]Team, error) {
	var out struct{ Teams []Team }
	err := c.do(ctx, http.MethodGet, "/v2/teams", url.Values{"limit": {"100"}}, nil, &out)
	return out.Teams, err
}

// ListProjects returns {id, name} for projects visible to the token (GET /v10/projects).
func (c *Client) ListProjects(ctx context.Context) ([]map[string]string, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, "/v10/projects", url.Values{"limit": {"100"}}, nil, &raw); err != nil {
		return nil, err
	}
	type proj struct{ ID, Name string }
	var wrapped struct{ Projects []proj }
	var list []proj
	if json.Unmarshal(raw, &wrapped) != nil || wrapped.Projects == nil {
		_ = json.Unmarshal(raw, &list)
	} else {
		list = wrapped.Projects
	}
	out := make([]map[string]string, 0, len(list))
	for _, p := range list {
		out = append(out, map[string]string{"id": p.ID, "name": p.Name})
	}
	return out, nil
}

// Drain is a Vercel Log Drain (GET/POST /v1/drains). Only the fields Veyl reads.
type Drain struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Status         string `json:"status"` // enabled | disabled | errored
	DisabledReason string `json:"disabledReason,omitempty"`
	Delivery       struct {
		Endpoint string `json:"endpoint"`
	} `json:"delivery"`
	DeliveryStats *struct {
		State     string `json:"state"` // healthy | failing | unknown
		Delivered int64  `json:"totalSuccessfulDeliveries"`
		Failed    int64  `json:"totalFailedDeliveries"`
	} `json:"deliveryStats,omitempty"`
}

func (c *Client) ListDrains(ctx context.Context) ([]Drain, error) {
	var out struct{ Drains []Drain }
	err := c.do(ctx, http.MethodGet, "/v1/drains", url.Values{}, nil, &out)
	return out.Drains, err
}

// CreateDrain sends one project's request logs (build logs excluded) to endpoint as NDJSON,
// signed with secret in x-vercel-signature.
func (c *Client) CreateDrain(ctx context.Context, name, projectID, endpoint, secret string) (Drain, error) {
	body := map[string]any{
		"name": name, "projects": "some", "projectIds": []string{projectID},
		"schemas": map[string]any{"log": map[string]string{"version": "v1"}},
		"filter":  map[string]any{"version": "v2", "filter": map[string]string{"type": "odata", "text": "log/source ne 'build'"}},
		"delivery": map[string]any{"type": "http", "endpoint": endpoint, "encoding": "ndjson", "compression": "none",
			"headers": map[string]string{}, "secret": secret},
		"source": map[string]string{"kind": "self-served"},
	}
	var d Drain
	err := c.do(ctx, http.MethodPost, "/v1/drains", url.Values{}, body, &d)
	return d, err
}

// DeleteDrain removes a drain; an already-deleted drain is not an error.
func (c *Client) DeleteDrain(ctx context.Context, id string) error {
	if err := c.do(ctx, http.MethodDelete, "/v1/drains/"+url.PathEscape(id), url.Values{}, nil, nil); err != nil && !IsStatus(err, 404) {
		return err
	}
	return nil
}

// TestDrain asks Vercel to send sample logs to endpoint now, signed with secret. It reports
// whether the endpoint accepted them and, if not, the status code it answered.
func (c *Client) TestDrain(ctx context.Context, endpoint, secret string) (ok bool, status int, err error) {
	body := map[string]any{"schemas": map[string]any{"log": map[string]string{"version": "v1"}},
		"delivery": map[string]any{"type": "http", "endpoint": endpoint, "encoding": "ndjson", "compression": "none", "headers": map[string]string{}, "secret": secret}}
	var out struct {
		Status     string `json:"status"`
		StatusCode int    `json:"statusCode"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/drains/test", url.Values{}, body, &out); err != nil {
		return false, 0, err
	}
	return out.Status != "failure", out.StatusCode, nil
}
