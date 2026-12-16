package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Clients and their accesses (DFIRIA). A client is a company row; its DFIRIA
// fields are the domains it owns (checked against the accounts an access may
// touch) and the LLM profiles approved for its data. Every access belongs to
// exactly one client; task_client_accesses can only link a task and an access
// of the same client (both foreign keys carry the client id). The secret fields
// of an access are sealed at rest (colAccessSecret) and never leave the server.

// Client is a company with its DFIRIA settings.
type Client struct {
	ID                   int64     `json:"id"`
	Name                 string    `json:"name"`
	Domains              []string  `json:"domains"`
	AllowedLLMProfileIDs []int64   `json:"allowed_llm_profile_ids"`
	Notes                string    `json:"notes"`
	AccessCount          int       `json:"access_count"`
	CreatedAt            time.Time `json:"created_at"`
}

var (
	ErrClientNotFound     = errors.New("client not found")
	ErrAccessNotFound     = errors.New("access not found")
	ErrAccessNotGranted   = errors.New("this access is not granted to this task")
	ErrAccessDisabled     = errors.New("this access is disabled")
	ErrTaskHasNoClient    = errors.New("the task has no client: accesses can only be used by a task assigned to a client")
	ErrAccessOtherClient  = errors.New("the access belongs to another client than the task")
	ErrModelNotApproved   = errors.New("an LLM profile not approved for this client's data")
	ErrClientNoModels     = errors.New("no LLM profile is approved for this client's data: set the client's approved models first")
	ErrClientNameRequired = errors.New("client name is required")
)

// NormalizeClientDomains lower-cases, trims and de-duplicates domain names.
func NormalizeClientDomains(in []string) ([]string, error) {
	var out []string
	for _, d := range in {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		d = strings.TrimPrefix(d, "@")
		if d == "" || slices.Contains(out, d) {
			continue
		}
		if !strings.Contains(d, ".") || strings.ContainsAny(d, " /\\@'\"*") || len(d) > 253 {
			return nil, fmt.Errorf("%q is not a domain name", d)
		}
		out = append(out, d)
	}
	return out, nil
}

// DomainOf returns the lower-cased domain of a user principal name or address.
func DomainOf(upn string) string {
	if i := strings.LastIndexByte(upn, '@'); i >= 0 {
		return strings.ToLower(strings.TrimSpace(upn[i+1:]))
	}
	return ""
}

// ClientOwnsDomain reports whether domain is one of the client's domains or a
// subdomain of one.
func (c Client) ClientOwnsDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, d := range c.Domains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

const clientCols = `c.id, c.name, array_to_json(c.domains)::text, array_to_json(c.allowed_llm_profile_ids)::text, c.notes, c.created_at,
(SELECT count(*) FROM client_accesses a WHERE a.company_id = c.id)`

func scanClient(sc interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var doms, llms string
	if err := sc.Scan(&c.ID, &c.Name, &doms, &llms, &c.Notes, &c.CreatedAt, &c.AccessCount); err != nil {
		return c, err
	}
	_ = json.Unmarshal([]byte(doms), &c.Domains)
	_ = json.Unmarshal([]byte(llms), &c.AllowedLLMProfileIDs)
	if c.Domains == nil {
		c.Domains = []string{}
	}
	if c.AllowedLLMProfileIDs == nil {
		c.AllowedLLMProfileIDs = []int64{}
	}
	return c, nil
}

// Clients lists every client.
func (d *DB) Clients() ([]Client, error) {
	rows, err := d.Query(`SELECT ` + clientCols + ` FROM companies c ORDER BY lower(c.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ClientByID returns one client.
func (d *DB) ClientByID(id int64) (Client, error) {
	c, err := scanClient(d.QueryRow(`SELECT `+clientCols+` FROM companies c WHERE c.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrClientNotFound
	}
	return c, err
}

// ClientInput creates or updates a client's DFIRIA fields.
type ClientInput struct {
	Name                 string
	Domains              []string
	AllowedLLMProfileIDs []int64
	Notes                string
}

func (d *DB) normalizeClientInput(in ClientInput) (ClientInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return in, ErrClientNameRequired
	}
	doms, err := NormalizeClientDomains(in.Domains)
	if err != nil {
		return in, err
	}
	in.Domains = doms
	var ids []int64
	for _, id := range in.AllowedLLMProfileIDs {
		if id <= 0 || slices.Contains(ids, id) {
			continue
		}
		p, err := d.ProfileByID(id)
		if err != nil {
			return in, err
		}
		if p == nil {
			return in, fmt.Errorf("LLM profile #%d does not exist", id)
		}
		ids = append(ids, id)
	}
	in.AllowedLLMProfileIDs = ids
	in.Notes = strings.TrimSpace(in.Notes)
	if len(in.Notes) > 4000 {
		return in, errors.New("notes are limited to 4000 characters")
	}
	return in, nil
}

// CreateClient creates a client (a company row).
func (d *DB) CreateClient(in ClientInput) (Client, error) {
	in, err := d.normalizeClientInput(in)
	if err != nil {
		return Client{}, err
	}
	id, created, err := d.Companies().UpsertCompany(in.Name, "")
	if err != nil {
		return Client{}, err
	}
	if !created {
		return Client{}, fmt.Errorf("a client named %q already exists", in.Name)
	}
	return d.UpdateClient(id, in)
}

// UpdateClient replaces a client's name, domains, approved models and notes.
func (d *DB) UpdateClient(id int64, in ClientInput) (Client, error) {
	in, err := d.normalizeClientInput(in)
	if err != nil {
		return Client{}, err
	}
	if in.Domains == nil {
		in.Domains = []string{}
	}
	if in.AllowedLLMProfileIDs == nil {
		in.AllowedLLMProfileIDs = []int64{}
	}
	doms, _ := json.Marshal(in.Domains)
	llms, _ := json.Marshal(in.AllowedLLMProfileIDs)
	res, err := d.Exec(`
UPDATE companies SET name = $2,
    domains = ARRAY(SELECT jsonb_array_elements_text($3::jsonb)),
    allowed_llm_profile_ids = ARRAY(SELECT jsonb_array_elements_text($4::jsonb)::bigint),
    notes = $5
WHERE id = $1`, id, in.Name, string(doms), string(llms), in.Notes)
	if err != nil {
		return Client{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Client{}, ErrClientNotFound
	}
	return d.ClientByID(id)
}

// TaskClient returns the client a task is assigned to, or ErrTaskHasNoClient.
func (d *DB) TaskClient(taskID int64) (Client, error) {
	var cid sql.NullInt64
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id = $1`, taskID).Scan(&cid); err != nil {
		return Client{}, err
	}
	if !cid.Valid {
		return Client{}, ErrTaskHasNoClient
	}
	return d.ClientByID(cid.Int64)
}

// SetTaskClient assigns a task to a client (nil removes it). Changing the
// client of a task that holds granted accesses is refused by the foreign key:
// revoke them first.
func (d *DB) SetTaskClient(taskID int64, clientID *int64) error {
	_, err := d.Exec(`UPDATE tasks SET company_id = $2 WHERE id = $1`, taskID, clientID)
	if err != nil && strings.Contains(err.Error(), "task_client_accesses") {
		return errors.New("the task has accesses granted: revoke them before changing its client")
	}
	return err
}

// CheckClientModels verifies that every profile id is approved for the client.
func (c Client) CheckClientModels(profileIDs []int64) error {
	if len(c.AllowedLLMProfileIDs) == 0 {
		return ErrClientNoModels
	}
	for _, id := range profileIDs {
		if !slices.Contains(c.AllowedLLMProfileIDs, id) {
			return fmt.Errorf("%w (profile #%d, client %s)", ErrModelNotApproved, id, c.Name)
		}
	}
	return nil
}

// Access is a client access. Config holds the template's non-secret fields;
// the secret fields are only returned by AccessSecret.
type Access struct {
	ID            int64             `json:"id"`
	ClientID      int64             `json:"client_id"`
	ClientName    string            `json:"client_name"`
	Type          string            `json:"type"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Config        map[string]string `json:"config"`
	SecretFields  []string          `json:"secret_fields_set"` // names of the stored secret fields
	Enabled       bool              `json:"enabled"`
	LastTestAt    *time.Time        `json:"last_test_at,omitempty"`
	LastTestOK    *bool             `json:"last_test_ok,omitempty"`
	LastTestError string            `json:"last_test_error,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

const accessCols = `a.id, a.company_id, c.name, a.type, a.name, a.description, a.config::text, a.secret, a.enabled,
a.last_test_at, a.last_test_ok, a.last_test_error, a.created_at, a.updated_at`

// scanAccess reads an access; the secret is decrypted into secret (nil skips it).
func scanAccess(sc interface{ Scan(...any) error }, secret *map[string]string) (Access, error) {
	var a Access
	var cfg, sealed string
	if err := sc.Scan(&a.ID, &a.ClientID, &a.ClientName, &a.Type, &a.Name, &a.Description, &cfg, &sealed, &a.Enabled,
		&a.LastTestAt, &a.LastTestOK, &a.LastTestError, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return a, err
	}
	_ = json.Unmarshal([]byte(cfg), &a.Config)
	if a.Config == nil {
		a.Config = map[string]string{}
	}
	a.SecretFields = []string{}
	if sealed != "" {
		plain, err := openSecret(colAccessSecret, sealed)
		if err != nil {
			return a, fmt.Errorf("access #%d secret: %w", a.ID, err)
		}
		var m map[string]string
		_ = json.Unmarshal([]byte(plain), &m)
		for k, v := range m {
			if v != "" {
				a.SecretFields = append(a.SecretFields, k)
			}
		}
		slices.Sort(a.SecretFields)
		if secret != nil {
			*secret = m
		}
	}
	return a, nil
}

// Accesses lists the accesses of a client (clientID 0 = every client).
func (d *DB) Accesses(clientID int64) ([]Access, error) {
	q := `SELECT ` + accessCols + ` FROM client_accesses a JOIN companies c ON c.id = a.company_id`
	args := []any{}
	if clientID > 0 {
		q += ` WHERE a.company_id = $1`
		args = append(args, clientID)
	}
	rows, err := d.Query(q+` ORDER BY lower(c.name), lower(a.name)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Access{}
	for rows.Next() {
		a, err := scanAccess(rows, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AccessByID returns an access without its secret.
func (d *DB) AccessByID(id int64) (Access, error) {
	a, err := scanAccess(d.QueryRow(`SELECT `+accessCols+` FROM client_accesses a JOIN companies c ON c.id = a.company_id WHERE a.id = $1`, id), nil)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrAccessNotFound
	}
	return a, err
}

// AccessWithSecret returns an access and its decrypted secret fields. Only the
// server uses it, to open a connection.
func (d *DB) AccessWithSecret(id int64) (Access, map[string]string, error) {
	var sec map[string]string
	a, err := scanAccess(d.QueryRow(`SELECT `+accessCols+` FROM client_accesses a JOIN companies c ON c.id = a.company_id WHERE a.id = $1`, id), &sec)
	if errors.Is(err, sql.ErrNoRows) {
		return a, nil, ErrAccessNotFound
	}
	if sec == nil {
		sec = map[string]string{}
	}
	return a, sec, err
}

// AccessInput creates or updates an access. On update, a secret field left
// empty keeps its stored value.
type AccessInput struct {
	ClientID    int64
	Type        string
	Name        string
	Description string
	Config      map[string]string
	Secret      map[string]string
	Enabled     bool
}

func sealAccessSecret(m map[string]string) (string, error) {
	clean := map[string]string{}
	for k, v := range m {
		if v = strings.TrimSpace(v); v != "" {
			clean[k] = v
		}
	}
	if len(clean) == 0 {
		return "", nil
	}
	b, _ := json.Marshal(clean)
	return sealSecret(colAccessSecret, string(b))
}

// CreateAccess stores a new access for a client. The caller has validated the
// fields against the access template.
func (d *DB) CreateAccess(in AccessInput) (Access, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || in.ClientID <= 0 || in.Type == "" {
		return Access{}, errors.New("client, type and name are required")
	}
	cfg, _ := json.Marshal(in.Config)
	sealed, err := sealAccessSecret(in.Secret)
	if err != nil {
		return Access{}, err
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO client_accesses(company_id, type, name, description, config, secret, enabled)
VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7) RETURNING id`,
		in.ClientID, in.Type, in.Name, strings.TrimSpace(in.Description), string(cfg), sealed, in.Enabled).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "client_accesses_company_id_name_key") {
			return Access{}, fmt.Errorf("this client already has an access named %q", in.Name)
		}
		return Access{}, err
	}
	return d.AccessByID(id)
}

// UpdateAccess replaces an access's name, description, config, enabled flag
// and the secret fields given (empty ones keep the stored value). Its client
// and type never change.
func (d *DB) UpdateAccess(id int64, in AccessInput) (Access, error) {
	cur, sec, err := d.AccessWithSecret(id)
	if err != nil {
		return Access{}, err
	}
	for k, v := range in.Secret {
		if strings.TrimSpace(v) != "" {
			sec[k] = v
		}
	}
	sealed, err := sealAccessSecret(sec)
	if err != nil {
		return Access{}, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = cur.Name
	}
	cfg, _ := json.Marshal(in.Config)
	_, err = d.Exec(`
UPDATE client_accesses SET name = $2, description = $3, config = $4::jsonb, secret = $5, enabled = $6,
    last_test_at = NULL, last_test_ok = NULL, last_test_error = ''
WHERE id = $1`, id, name, strings.TrimSpace(in.Description), string(cfg), sealed, in.Enabled)
	if err != nil {
		return Access{}, err
	}
	return d.AccessByID(id)
}

// DeleteAccess removes an access and its grants.
func (d *DB) DeleteAccess(id int64) error {
	res, err := d.Exec(`DELETE FROM client_accesses WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrAccessNotFound
	}
	return nil
}

// RecordAccessTest stores the outcome of a connection test.
func (d *DB) RecordAccessTest(id int64, testErr error) error {
	msg := ""
	if testErr != nil {
		msg = testErr.Error()
		if len(msg) > 1000 {
			msg = msg[:1000]
		}
	}
	_, err := d.Exec(`UPDATE client_accesses SET last_test_at = now(), last_test_ok = $2, last_test_error = $3 WHERE id = $1`,
		id, testErr == nil, msg)
	return err
}

// GrantTaskAccess grants an access to a task. Both must belong to the same
// client: the database refuses anything else.
func (d *DB) GrantTaskAccess(taskID, accessID int64) error {
	client, err := d.TaskClient(taskID)
	if err != nil {
		return err
	}
	a, err := d.AccessByID(accessID)
	if err != nil {
		return err
	}
	if a.ClientID != client.ID {
		return ErrAccessOtherClient
	}
	_, err = d.Exec(`INSERT INTO task_client_accesses(task_id, access_id, company_id) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING`, taskID, accessID, client.ID)
	return err
}

// RevokeTaskAccess removes a grant.
func (d *DB) RevokeTaskAccess(taskID, accessID int64) error {
	_, err := d.Exec(`DELETE FROM task_client_accesses WHERE task_id = $1 AND access_id = $2`, taskID, accessID)
	return err
}

// TaskAccesses lists the accesses granted to a task (without secrets).
func (d *DB) TaskAccesses(taskID int64) ([]Access, error) {
	rows, err := d.Query(`SELECT `+accessCols+`
FROM task_client_accesses g
JOIN tasks t ON t.id = g.task_id AND t.company_id = g.company_id
JOIN client_accesses a ON a.id = g.access_id AND a.company_id = g.company_id
JOIN companies c ON c.id = a.company_id
WHERE g.task_id = $1 ORDER BY lower(a.name)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Access{}
	for rows.Next() {
		a, err := scanAccess(rows, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UseTaskAccess is the one path to an access's secret during an
// investigation: it re-checks, at the time of use, that the access is granted
// to the task, that task and access belong to the same client and that the
// access is enabled, and returns the access, its secret and the client.
func (d *DB) UseTaskAccess(taskID, accessID int64) (Access, map[string]string, Client, error) {
	client, err := d.TaskClient(taskID)
	if err != nil {
		return Access{}, nil, Client{}, err
	}
	var granted bool
	if err := d.QueryRow(`
SELECT EXISTS (SELECT 1 FROM task_client_accesses g
JOIN tasks t ON t.id = g.task_id AND t.company_id = g.company_id
JOIN client_accesses a ON a.id = g.access_id AND a.company_id = g.company_id
WHERE g.task_id = $1 AND g.access_id = $2 AND g.company_id = $3)`, taskID, accessID, client.ID).Scan(&granted); err != nil {
		return Access{}, nil, client, err
	}
	if !granted {
		return Access{}, nil, client, ErrAccessNotGranted
	}
	a, sec, err := d.AccessWithSecret(accessID)
	if err != nil {
		return a, nil, client, err
	}
	if a.ClientID != client.ID {
		return Access{}, nil, client, ErrAccessOtherClient
	}
	if !a.Enabled {
		return a, nil, client, ErrAccessDisabled
	}
	return a, sec, client, nil
}

// AccessUsage is one recorded use of an access.
type AccessUsage struct {
	ID       int64     `json:"id"`
	AccessID *int64    `json:"access_id,omitempty"`
	ClientID int64     `json:"client_id"`
	TaskID   int64     `json:"task_id"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	OK       bool      `json:"ok"`
	Detail   string    `json:"detail"`
	At       time.Time `json:"at"`
}

// RecordAccessUse appends to the access usage log.
func (d *DB) RecordAccessUse(accessID, clientID, taskID int64, actor, action string, ok bool, detail string) {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	var aid any
	if accessID > 0 {
		aid = accessID
	}
	_, _ = d.Exec(`INSERT INTO client_access_usage(access_id, company_id, task_id, actor, action, ok, detail) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		aid, clientID, taskID, actor, action, ok, detail)
}

// AccessUsageLog lists the latest uses of an access.
func (d *DB) AccessUsageLog(accessID int64, limit int) ([]AccessUsage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, access_id, COALESCE(company_id,0), COALESCE(task_id,0), actor, action, ok, detail, at
FROM client_access_usage WHERE access_id = $1 ORDER BY id DESC LIMIT $2`, accessID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessUsage{}
	for rows.Next() {
		var u AccessUsage
		if err := rows.Scan(&u.ID, &u.AccessID, &u.ClientID, &u.TaskID, &u.Actor, &u.Action, &u.OK, &u.Detail, &u.At); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
