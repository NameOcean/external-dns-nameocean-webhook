// Package nameocean is a small client for the parts of NameOcean's API v1
// (https://nameocean.net/developers/api/) that external-dns needs.
package nameocean

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is NameOcean's API address.
const DefaultBaseURL = "https://nameocean.net/api/v1"

// Record is a DNS record as the API reads and writes it. Which fields are set
// depends on the type.
type Record struct {
	ID       int64  `json:"id,omitempty"`
	Type     string `json:"type"`
	Hostname string `json:"hostname"`
	TTL      string `json:"ttl,omitempty"`
	IP       string `json:"ip,omitempty"`
	Target   string `json:"target,omitempty"`
	Text     string `json:"text,omitempty"`
	Priority *int   `json:"priority,omitempty"`
	Weight   *int   `json:"weight,omitempty"`
	Port     *int   `json:"port,omitempty"`
	Flags    *int   `json:"flags,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Value    string `json:"value,omitempty"`
}

// Error is an API error: {"error": "...", "code": "...", "field": "..."}.
type Error struct {
	Status  int
	Message string `json:"error"`
	Code    string `json:"code"`
	Field   string `json:"field"`
	raw     string
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = strings.TrimSpace(e.raw)
	}
	if e.Field != "" {
		msg += " (field " + e.Field + ")"
	}
	return fmt.Sprintf("nameocean API: HTTP %d: %s", e.Status, msg)
}

// Temporary says whether retrying later may succeed (rate limit, server error).
func (e *Error) Temporary() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// Client calls the NameOcean API with one API key.
type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
}

// New returns a client with a 30 second timeout.
func New(apiKey, baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		APIKey:     apiKey,
		BaseURL:    strings.TrimSuffix(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
		UserAgent:  "external-dns-nameocean-webhook",
	}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("nameocean API: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode, raw: string(raw)}
		_ = json.Unmarshal(raw, e)
		e.Status = resp.StatusCode
		return e
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Zones lists the DNS zones the key can see.
func (c *Client) Zones(ctx context.Context) ([]string, error) {
	var out struct {
		Zones []struct {
			Name string `json:"name"`
		} `json:"zones"`
	}
	if err := c.do(ctx, http.MethodGet, "/dns", nil, &out); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out.Zones))
	for _, z := range out.Zones {
		names = append(names, strings.ToLower(strings.TrimSuffix(z.Name, ".")))
	}
	return names, nil
}

func recordsPath(zone string) string {
	return "/dns/" + url.PathEscape(zone) + "/records"
}

// Records lists a zone's records.
func (c *Client) Records(ctx context.Context, zone string) ([]Record, error) {
	var out struct {
		Records []Record `json:"records"`
	}
	err := c.do(ctx, http.MethodGet, recordsPath(zone), nil, &out)
	return out.Records, err
}

// Create adds a record and returns it as stored.
func (c *Client) Create(ctx context.Context, zone string, r Record) (Record, error) {
	var out Record
	r.ID = 0
	err := c.do(ctx, http.MethodPost, recordsPath(zone), r, &out)
	return out, err
}

// Update changes an existing record to the fields set in r.
func (c *Client) Update(ctx context.Context, zone string, existing Record, r Record) (Record, error) {
	var out Record
	r.ID = 0
	path := recordsPath(zone) + "/" + existing.Type + "/" + strconv.FormatInt(existing.ID, 10)
	err := c.do(ctx, http.MethodPatch, path, r, &out)
	return out, err
}

// Delete removes a record. A record that is already gone is not an error.
func (c *Client) Delete(ctx context.Context, zone string, r Record) error {
	path := recordsPath(zone) + "/" + r.Type + "/" + strconv.FormatInt(r.ID, 10)
	err := c.do(ctx, http.MethodDelete, path, nil, nil)
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusNotFound {
		return nil
	}
	return err
}
