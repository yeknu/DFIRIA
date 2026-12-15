package m365

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // only to display the thumbprint the Entra portal shows
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultGraphBase = "https://graph.microsoft.com"
	defaultLoginBase = "https://login.microsoftonline.com"
	maxBody          = 64 << 20 // one Graph page
	maxAttempts      = 6
)

func sha1Hex(b []byte) string {
	s := sha1.Sum(b) //nolint:gosec
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

// Client is an app-only Microsoft Graph client: GET/POST with retries on
// throttling (429/503/504, honouring Retry-After) and @odata.nextLink paging
// that never leaves the Graph host.
type Client struct {
	graphBase string
	http      *http.Client
	tokens    *tokenSource
	sleep     func(context.Context, time.Duration) error
	// CallLog, when set, receives one line per HTTP call (method, path, status):
	// the collection's chain-of-custody log. It never sees tokens or bodies.
	CallLog func(method, path string, status int, took time.Duration)
}

// Option adjusts a Client (tests point it at a fake Graph).
type Option func(*Client)

// WithEndpoints overrides the Graph and login base URLs.
func WithEndpoints(graphBase, loginBase string) Option {
	return func(c *Client) {
		c.graphBase = strings.TrimRight(graphBase, "/")
		c.tokens.loginBase = strings.TrimRight(loginBase, "/")
		c.tokens.scope = c.graphBase + "/.default"
	}
}

// WithHTTPClient sets the HTTP client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.http = h; c.tokens.http = h }
}

// WithClock replaces time.Now and the backoff sleep (tests).
func WithClock(now func() time.Time, sleep func(context.Context, time.Duration) error) Option {
	return func(c *Client) { c.tokens.now = now; c.sleep = sleep }
}

// NewClient builds a client for the signer's tenant.
func NewClient(s *Signer, opts ...Option) *Client {
	h := &http.Client{Timeout: 2 * time.Minute}
	c := &Client{
		graphBase: defaultGraphBase,
		http:      h,
		tokens: &tokenSource{
			signer: s, http: h, loginBase: defaultLoginBase,
			scope: defaultGraphBase + "/.default", now: time.Now,
		},
		sleep: sleepCtx,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// GraphError is a non-2xx Graph answer.
type GraphError struct {
	Status  int
	Code    string
	Message string
}

func (e *GraphError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("graph %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("graph %d: %s", e.Status, e.Message)
}

// Forbidden reports a missing permission or license (401/403).
func (e *GraphError) Forbidden() bool { return e.Status == 401 || e.Status == 403 }

// Ping fetches a token: it proves the tenant, app and certificate are accepted.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.tokens.get(ctx)
	return err
}

// do sends one request with retries. path is relative to the Graph base
// ("/v1.0/...") or an absolute nextLink on the same host.
func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	target, err := c.resolve(path)
	if err != nil {
		return nil, err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		tok, err := c.tokens.get(ctx)
		if err != nil {
			return nil, err
		}
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Prefer", "include-unknown-enum-members")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		start := c.tokens.now()
		resp, err := c.http.Do(req)
		if err != nil {
			if attempt >= maxAttempts || ctx.Err() != nil {
				return nil, err
			}
			if err := c.sleep(ctx, jitter(backoff)); err != nil {
				return nil, err
			}
			backoff *= 2
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if c.CallLog != nil {
			c.CallLog(method, redactPath(target), resp.StatusCode, c.tokens.now().Sub(start))
		}
		if rerr != nil {
			return nil, rerr
		}
		if len(data) > maxBody {
			return nil, errors.New("graph response larger than 64 MiB")
		}
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return data, nil
		case resp.StatusCode == 429 || resp.StatusCode == 503 || resp.StatusCode == 504:
			if attempt >= maxAttempts {
				return nil, graphError(resp.StatusCode, data)
			}
			wait := jitter(backoff)
			if ra := retryAfter(resp.Header.Get("Retry-After")); ra > 0 {
				wait = ra
			}
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
			backoff *= 2
		default:
			return nil, graphError(resp.StatusCode, data)
		}
	}
}

func (c *Client) resolve(path string) (string, error) {
	if strings.HasPrefix(path, "/") {
		return c.graphBase + path, nil
	}
	u, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	base, _ := url.Parse(c.graphBase)
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return "", fmt.Errorf("refusing nextLink outside %s", base.Host)
	}
	return u.String(), nil
}

// redactPath keeps the path and the parameter names but not their values: the
// call log must not repeat the custodian's address in every line.
func redactPath(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "?"
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	if len(names) == 0 {
		return u.Path
	}
	return u.Path + "?" + strings.Join(sortedCopy(names), "&")
}

func graphError(status int, data []byte) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	msg := e.Error.Message
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &GraphError{Status: status, Code: e.Error.Code, Message: firstLine(msg)}
}

func retryAfter(h string) time.Duration {
	if h == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n >= 0 {
		d := time.Duration(n) * time.Second
		if d > 5*time.Minute {
			d = 5 * time.Minute
		}
		return d
	}
	return 0
}

func jitter(d time.Duration) time.Duration {
	if d > 2*time.Minute {
		d = 2 * time.Minute
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// page is one collection page.
type page struct {
	Value    []json.RawMessage `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}

// List follows @odata.nextLink from path and calls emit for every item, with
// an optional pause between pages (per-API throttling budgets).
func (c *Client) List(ctx context.Context, path string, pause time.Duration, emit func(json.RawMessage) error) error {
	next := path
	for next != "" {
		data, err := c.do(ctx, http.MethodGet, next, nil)
		if err != nil {
			return err
		}
		var p page
		if err := json.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("decode page: %w", err)
		}
		for _, item := range p.Value {
			if err := emit(item); err != nil {
				return err
			}
		}
		next = p.NextLink
		if next != "" && pause > 0 {
			if err := c.sleep(ctx, pause); err != nil {
				return err
			}
		}
	}
	return nil
}

// Get fetches one JSON object.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	data, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// Post sends a JSON body and decodes the answer.
func (c *Client) Post(ctx context.Context, path string, body, out any) error {
	data, err := c.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
