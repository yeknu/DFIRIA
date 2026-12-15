package m365

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Source names, in collection order.
const (
	SourceAudit           = "audit"                  // Purview audit log query (SharePoint/OneDrive/Exchange/Entra records)
	SourceSignIns         = "signins"                // Entra interactive sign-ins (v1.0)
	SourceSignInsNonInter = "signins_noninteractive" // Entra non-interactive sign-ins (beta)
	SourceDirectoryAudits = "directory_audits"       // Entra directory audits
	SourceInboxRules      = "inbox_rules"            // current Inbox rules
	SourceMessageTrace    = "message_trace"          // Exchange message trace (metadata only)
	SourceAlerts          = "alerts"                 // Defender / Purview alerts_v2 that mention the custodian
)

// AllSources lists every source in collection order.
var AllSources = []string{
	SourceAudit, SourceSignIns, SourceSignInsNonInter, SourceDirectoryAudits,
	SourceInboxRules, SourceMessageTrace, SourceAlerts,
}

// Scope is what the operator authorized for a case: the custodians and the
// time range. Collect refuses anything outside it.
type Scope struct {
	Custodians []string  // user principal names, compared case-insensitively
	From, To   time.Time // inclusive range
}

// Request is one collection.
type Request struct {
	UPN     string
	From    time.Time
	To      time.Time
	Sources []string
}

// Validate checks the request against the authorized scope.
func (r *Request) Validate(scope Scope, now time.Time) error {
	r.UPN = strings.ToLower(strings.TrimSpace(r.UPN))
	if !validUPN(r.UPN) {
		return errors.New("upn must be a user principal name such as name@contoso.com")
	}
	if !slices.ContainsFunc(scope.Custodians, func(c string) bool { return strings.EqualFold(strings.TrimSpace(c), r.UPN) }) {
		return fmt.Errorf("%s is not an authorized custodian for this case", r.UPN)
	}
	if r.From.IsZero() || r.To.IsZero() || !r.From.Before(r.To) {
		return errors.New("from must be before to")
	}
	if r.From.Before(scope.From) || r.To.After(scope.To) {
		return fmt.Errorf("the range must stay within the authorized range %s – %s",
			scope.From.UTC().Format(time.DateOnly), scope.To.UTC().Format(time.DateOnly))
	}
	if r.To.After(now) {
		r.To = now
	}
	if len(r.Sources) == 0 {
		r.Sources = slices.Clone(AllSources)
	}
	for _, s := range r.Sources {
		if !slices.Contains(AllSources, s) {
			return fmt.Errorf("unknown source %q", s)
		}
	}
	return nil
}

func validUPN(s string) bool {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at != strings.LastIndexByte(s, '@') || at == len(s)-1 || len(s) > 256 {
		return false
	}
	return !strings.ContainsAny(s, " '\"\\/()<>,;:\t\r\n")
}

// SourceResult is one source's outcome in the manifest.
type SourceResult struct {
	Source   string    `json:"source"`
	Status   string    `json:"status"` // ok | empty | forbidden | error | partial
	Records  int       `json:"records"`
	File     string    `json:"file,omitempty"`
	SHA256   string    `json:"sha256,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
	Query    string    `json:"query"`
	Note     string    `json:"note,omitempty"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
}

// Manifest is written next to the evidence files (manifest.json).
type Manifest struct {
	Collector string         `json:"collector"`
	TenantID  string         `json:"tenant_id"`
	ClientID  string         `json:"client_id"`
	CertX5T   string         `json:"certificate_x5t_s256"`
	UPN       string         `json:"upn"`
	From      time.Time      `json:"from"`
	To        time.Time      `json:"to"`
	Started   time.Time      `json:"started"`
	Finished  time.Time      `json:"finished"`
	Sources   []SourceResult `json:"sources"`
	CallLog   string         `json:"call_log"`
}

// Collector runs collections into a directory.
type Collector struct {
	Client *Client
	Signer *Signer
	// AuditPoll and AuditTimeout bound the Purview audit query wait.
	AuditPoll    time.Duration
	AuditTimeout time.Duration
	// Progress, when set, receives a short line per step.
	Progress func(string)
	now      func() time.Time
}

// NewCollector wires a collector for the signer.
func NewCollector(s *Signer, c *Client) *Collector {
	return &Collector{Client: c, Signer: s, AuditPoll: 20 * time.Second, AuditTimeout: 3 * time.Hour, now: time.Now}
}

func (col *Collector) progress(f string, a ...any) {
	if col.Progress != nil {
		col.Progress(fmt.Sprintf(f, a...))
	}
}

// Run collects every requested source into dir (created, must be empty) and
// writes manifest.json, calls.log and SHA256SUMS. A failing source does not
// stop the others: its status and error go to the manifest.
func (col *Collector) Run(ctx context.Context, req Request, dir string) (*Manifest, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		return nil, errors.New("collection directory is not empty")
	}
	calls, err := os.OpenFile(filepath.Join(dir, "calls.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	defer calls.Close()
	col.Client.CallLog = func(method, path string, status int, took time.Duration) {
		fmt.Fprintf(calls, "%s %s %s %d %dms\n", col.now().UTC().Format(time.RFC3339), method, path, status, took.Milliseconds())
	}
	defer func() { col.Client.CallLog = nil }()

	m := &Manifest{
		Collector: "DFIRIA m365 collector v1",
		TenantID:  col.Signer.tenantID,
		ClientID:  col.Signer.clientID,
		CertX5T:   col.Signer.thumbprint,
		UPN:       req.UPN,
		From:      req.From.UTC(),
		To:        req.To.UTC(),
		Started:   col.now().UTC(),
		CallLog:   "calls.log",
	}
	for _, src := range req.Sources {
		if ctx.Err() != nil {
			break
		}
		col.progress("collecting %s", src)
		m.Sources = append(m.Sources, col.runSource(ctx, src, req, dir))
	}
	m.Finished = col.now().UTC()
	col.Client.CallLog = nil
	if err := calls.Close(); err != nil {
		return m, err
	}
	if err := writeJSON(filepath.Join(dir, "manifest.json"), m); err != nil {
		return m, err
	}
	if err := writeSums(dir); err != nil {
		return m, err
	}
	return m, ctx.Err()
}

func (col *Collector) runSource(ctx context.Context, src string, req Request, dir string) SourceResult {
	res := SourceResult{Source: src, Started: col.now().UTC()}
	file := src + ".jsonl"
	w, err := newJSONL(filepath.Join(dir, file))
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		res.Finished = col.now().UTC()
		return res
	}
	var note string
	switch src {
	case SourceAudit:
		res.Query, note, err = col.audit(ctx, req, w)
	case SourceSignIns:
		res.Query = "/v1.0/auditLogs/signIns?$filter=" + signInFilter(req)
		err = col.Client.List(ctx, res.Query, 2*time.Second, w.write)
	case SourceSignInsNonInter:
		res.Query = "/beta/auditLogs/signIns?$filter=" + signInFilter(req) +
			url.QueryEscape(" and signInEventTypes/any(t: t eq 'nonInteractiveUser')")
		err = col.Client.List(ctx, res.Query, 2*time.Second, w.write)
	case SourceDirectoryAudits:
		res.Query, err = col.directoryAudits(ctx, req, w)
	case SourceInboxRules:
		res.Query = "/v1.0/users/" + url.PathEscape(req.UPN) + "/mailFolders/inbox/messageRules"
		err = col.Client.List(ctx, res.Query, 0, w.write)
		note = "current state at collection time, not history"
	case SourceMessageTrace:
		res.Query, note, err = col.messageTrace(ctx, req, w)
	case SourceAlerts:
		res.Query, note, err = col.alerts(ctx, req, w)
	}
	cerr := w.close()
	if err == nil {
		err = cerr
	}
	res.Records, res.Bytes, res.SHA256, res.Note = w.n, w.size, w.sum(), note
	res.File = file
	res.Finished = col.now().UTC()
	var ge *GraphError
	switch {
	case err == nil && res.Records == 0:
		res.Status = "empty"
	case err == nil:
		res.Status = "ok"
	case errors.As(err, &ge) && ge.Forbidden():
		res.Status, res.Error = "forbidden", err.Error()
	case res.Records > 0:
		res.Status, res.Error = "partial", err.Error()
	default:
		res.Status, res.Error = "error", err.Error()
	}
	return res
}

func odataTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func odataString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func signInFilter(req Request) string {
	f := "userPrincipalName eq " + odataString(req.UPN) +
		" and createdDateTime ge " + odataTime(req.From) +
		" and createdDateTime le " + odataTime(req.To)
	return url.QueryEscape(f)
}

// audit runs a Purview audit log query for the custodian and streams its records.
func (col *Collector) audit(ctx context.Context, req Request, w *jsonl) (string, string, error) {
	const create = "/v1.0/security/auditLog/queries"
	body := map[string]any{
		"displayName":              "DFIRIA " + req.UPN + " " + col.now().UTC().Format(time.RFC3339),
		"filterStartDateTime":      odataTime(req.From),
		"filterEndDateTime":        odataTime(req.To),
		"userPrincipalNameFilters": []string{req.UPN},
	}
	var q struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := col.Client.Post(ctx, create, body, &q); err != nil {
		return create, "", err
	}
	if q.ID == "" {
		return create, "", errors.New("audit query created without an id")
	}
	path := create + "/" + url.PathEscape(q.ID)
	deadline := col.now().Add(col.AuditTimeout)
	var st struct {
		Status        string `json:"status"`
		LimitExceeded bool   `json:"isRecordCountLimitExceeded"`
	}
	for {
		if err := col.Client.Get(ctx, path, &st); err != nil {
			return path, "", err
		}
		switch st.Status {
		case "succeeded":
			note := "query " + q.ID
			if st.LimitExceeded {
				note += "; record limit exceeded: split the range and collect again"
			}
			return path + "/records", note, col.Client.List(ctx, path+"/records", 0, w.write)
		case "failed", "cancelled":
			return path, "", fmt.Errorf("audit query %s %s", q.ID, st.Status)
		}
		if col.now().After(deadline) {
			return path, "", fmt.Errorf("audit query %s still %s after %s", q.ID, st.Status, col.AuditTimeout)
		}
		col.progress("audit query %s: %s", q.ID, st.Status)
		if err := col.Client.sleep(ctx, col.AuditPoll); err != nil {
			return path, "", err
		}
	}
}

// directoryAudits collects audits initiated by the custodian, then those that
// target the custodian, de-duplicated by id.
func (col *Collector) directoryAudits(ctx context.Context, req Request, w *jsonl) (string, error) {
	rng := " and activityDateTime ge " + odataTime(req.From) + " and activityDateTime le " + odataTime(req.To)
	queries := []string{
		"/v1.0/auditLogs/directoryAudits?$filter=" + url.QueryEscape("initiatedBy/user/userPrincipalName eq "+odataString(req.UPN)+rng),
		"/v1.0/auditLogs/directoryAudits?$filter=" + url.QueryEscape("targetResources/any(t: t/userPrincipalName eq "+odataString(req.UPN)+")"+rng),
	}
	seen := map[string]bool{}
	emit := func(raw json.RawMessage) error {
		var id struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &id)
		if id.ID != "" {
			if seen[id.ID] {
				return nil
			}
			seen[id.ID] = true
		}
		return w.write(raw)
	}
	var errs []error
	for _, q := range queries {
		if err := col.Client.List(ctx, q, 2*time.Second, emit); err != nil {
			errs = append(errs, err)
		}
	}
	return strings.Join(queries, " | "), errors.Join(errs...)
}

// messageTrace pages the message trace in 10-day windows (the API maximum),
// messages sent by the custodian. Graph keeps 90 days.
func (col *Collector) messageTrace(ctx context.Context, req Request, w *jsonl) (string, string, error) {
	from := req.From
	floor := col.now().Add(-90 * 24 * time.Hour)
	note := "messages sent by the custodian; metadata only (no body)"
	if from.Before(floor) {
		from = floor
		note += "; the range was cut to the last 90 days (message trace retention)"
	}
	var queries []string
	for start := from; start.Before(req.To); start = start.Add(10 * 24 * time.Hour) {
		end := start.Add(10 * 24 * time.Hour)
		if end.After(req.To) {
			end = req.To
		}
		f := "senderAddress eq " + odataString(req.UPN) +
			" and receivedDateTime ge " + odataTime(start) + " and receivedDateTime le " + odataTime(end)
		q := "/v1.0/admin/exchange/tracing/messageTraces?$top=1000&$filter=" + url.QueryEscape(f)
		queries = append(queries, q)
		if err := col.Client.List(ctx, q, 3*time.Second, w.write); err != nil {
			return strings.Join(queries, " | "), note, err
		}
	}
	return strings.Join(queries, " | "), note, nil
}

// alerts keeps the alerts_v2 entries of the range that mention the custodian;
// alerts about other people are not written.
func (col *Collector) alerts(ctx context.Context, req Request, w *jsonl) (string, string, error) {
	f := "createdDateTime ge " + odataTime(req.From) + " and createdDateTime le " + odataTime(req.To)
	q := "/v1.0/security/alerts_v2?$top=500&$filter=" + url.QueryEscape(f)
	needle := []byte(strings.ToLower(req.UPN))
	skipped := 0
	err := col.Client.List(ctx, q, time.Second, func(raw json.RawMessage) error {
		if !bytes.Contains(bytes.ToLower(raw), needle) {
			skipped++
			return nil
		}
		return w.write(raw)
	})
	return q, fmt.Sprintf("only alerts that mention the custodian are kept; %d other alerts were not written", skipped), err
}

// jsonl writes one compact JSON record per line and hashes what it writes.
type jsonl struct {
	f    *os.File
	bw   *bufio.Writer
	h    hash.Hash
	n    int
	size int64
}

func newJSONL(path string) (*jsonl, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	j := &jsonl{f: f, h: sha256.New()}
	j.bw = bufio.NewWriterSize(io.MultiWriter(f, j.h), 1<<16)
	return j, nil
}

func (j *jsonl) write(raw json.RawMessage) error {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return fmt.Errorf("record is not JSON: %w", err)
	}
	buf.WriteByte('\n')
	n, err := j.bw.Write(buf.Bytes())
	j.size += int64(n)
	if err == nil {
		j.n++
	}
	return err
}

func (j *jsonl) close() error {
	err := j.bw.Flush()
	if cerr := j.f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (j *jsonl) sum() string { return hex.EncodeToString(j.h.Sum(nil)) }

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o640)
}

// writeSums writes SHA256SUMS (sha256sum -c format) for every file in dir.
func writeSums(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, e := range ents {
		if e.IsDir() || e.Name() == "SHA256SUMS" {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h.Sum(nil)), e.Name())
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o440)
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}
