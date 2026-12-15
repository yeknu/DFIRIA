package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Microsoft 365 connector (DFIRIA). The app registration lives in settings
// (the private key encrypted, secretSettingKeys); the authorization the
// operator records per task bounds every collection, and each collection is a
// row whose files live in tasks/<id>/evidence/m365/<dir>.

const (
	SettingM365TenantID    = "m365_tenant_id"
	SettingM365ClientID    = "m365_client_id"
	SettingM365Certificate = "m365_certificate"
	SettingM365PrivateKey  = "m365_private_key" // encrypted at rest

	M365CollectionRunning     = "running"
	M365CollectionDone        = "done"
	M365CollectionFailed      = "failed"
	M365CollectionInterrupted = "interrupted"

	m365MaxCustodians = 20
	m365TextMax       = 2000
)

// M365Config is the stored app registration. KeyPEM is only filled by
// M365Credentials (the agents and the HTTP API never see it).
type M365Config struct {
	TenantID string `json:"tenant_id"`
	ClientID string `json:"client_id"`
	CertPEM  string `json:"certificate"`
	KeyPEM   string `json:"-"`
	KeySet   bool   `json:"private_key_set"`
}

// M365Credentials reads the app registration, private key included.
func (d *DB) M365Credentials() (M365Config, error) {
	var c M365Config
	for key, dst := range map[string]*string{
		SettingM365TenantID: &c.TenantID, SettingM365ClientID: &c.ClientID,
		SettingM365Certificate: &c.CertPEM, SettingM365PrivateKey: &c.KeyPEM,
	} {
		v, _, err := d.GetSetting(key)
		if err != nil {
			return M365Config{}, err
		}
		*dst = v
	}
	c.KeySet = c.KeyPEM != ""
	return c, nil
}

// SaveM365Config stores the app registration. An empty keyPEM keeps the stored
// key (the UI never receives it back to resend it).
func (d *DB) SaveM365Config(tenantID, clientID, certPEM, keyPEM string) error {
	vals := map[string]string{
		SettingM365TenantID:    strings.TrimSpace(tenantID),
		SettingM365ClientID:    strings.TrimSpace(clientID),
		SettingM365Certificate: strings.TrimSpace(certPEM),
	}
	if strings.TrimSpace(keyPEM) != "" {
		vals[SettingM365PrivateKey] = strings.TrimSpace(keyPEM)
	}
	for k, v := range vals {
		if err := d.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}

// DeleteM365Config removes the app registration, private key included.
func (d *DB) DeleteM365Config() error {
	_, err := d.Exec(`DELETE FROM settings WHERE key = ANY(ARRAY[$1,$2,$3,$4])`,
		SettingM365TenantID, SettingM365ClientID, SettingM365Certificate, SettingM365PrivateKey)
	return err
}

// M365Authorization is what the operator authorized for a task.
type M365Authorization struct {
	TaskID       int64     `json:"task_id"`
	Custodians   []string  `json:"custodians"`
	From         time.Time `json:"from"`
	To           time.Time `json:"to"`
	AuthorizedBy string    `json:"authorized_by"`
	LegalBasis   string    `json:"legal_basis"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ErrM365NotAuthorized: the task has no recorded authorization.
var ErrM365NotAuthorized = errors.New("no Microsoft 365 authorization is recorded for this task: the operator records it on the task's Microsoft 365 tab")

// NormalizeM365Authorization validates an authorization before it is stored.
func NormalizeM365Authorization(a M365Authorization) (M365Authorization, error) {
	seen := map[string]bool{}
	var out []string
	for _, c := range a.Custodians {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		at := strings.IndexByte(c, '@')
		if at <= 0 || at == len(c)-1 || strings.ContainsAny(c, " '\"\\/()<>,;:") || len(c) > 256 {
			return a, fmt.Errorf("custodian %q is not a user principal name", c)
		}
		seen[c] = true
		out = append(out, c)
	}
	if len(out) == 0 {
		return a, errors.New("at least one custodian account is required")
	}
	if len(out) > m365MaxCustodians {
		return a, fmt.Errorf("at most %d custodians per task", m365MaxCustodians)
	}
	a.Custodians = out
	a.AuthorizedBy = strings.TrimSpace(a.AuthorizedBy)
	a.LegalBasis = strings.TrimSpace(a.LegalBasis)
	if a.AuthorizedBy == "" {
		return a, errors.New("who authorized the collection is required")
	}
	if len(a.AuthorizedBy) > m365TextMax || len(a.LegalBasis) > m365TextMax {
		return a, errors.New("authorized_by and legal_basis are limited to 2000 characters")
	}
	if a.From.IsZero() || a.To.IsZero() || !a.From.Before(a.To) {
		return a, errors.New("the date range is required and from must be before to")
	}
	return a, nil
}

// SetM365Authorization stores (or replaces) a task's authorization.
func (d *DB) SetM365Authorization(a M365Authorization) (M365Authorization, error) {
	a, err := NormalizeM365Authorization(a)
	if err != nil {
		return a, err
	}
	cust, _ := json.Marshal(a.Custodians)
	err = d.QueryRow(`
INSERT INTO task_m365_authorizations(task_id, custodians, date_from, date_to, authorized_by, legal_basis)
VALUES ($1, ARRAY(SELECT jsonb_array_elements_text($2::jsonb)), $3, $4, $5, $6)
ON CONFLICT (task_id) DO UPDATE SET
    custodians = EXCLUDED.custodians, date_from = EXCLUDED.date_from, date_to = EXCLUDED.date_to,
    authorized_by = EXCLUDED.authorized_by, legal_basis = EXCLUDED.legal_basis, updated_at = now()
RETURNING created_at, updated_at`,
		a.TaskID, string(cust), a.From.UTC(), a.To.UTC(), a.AuthorizedBy, a.LegalBasis).Scan(&a.CreatedAt, &a.UpdatedAt)
	return a, err
}

// M365AuthorizationFor returns a task's authorization or ErrM365NotAuthorized.
func (d *DB) M365AuthorizationFor(taskID int64) (M365Authorization, error) {
	a := M365Authorization{TaskID: taskID}
	var cust string
	err := d.QueryRow(`
SELECT array_to_json(custodians)::text, date_from, date_to, authorized_by, legal_basis, created_at, updated_at
FROM task_m365_authorizations WHERE task_id = $1`, taskID).
		Scan(&cust, &a.From, &a.To, &a.AuthorizedBy, &a.LegalBasis, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrM365NotAuthorized
	}
	if err != nil {
		return a, err
	}
	_ = json.Unmarshal([]byte(cust), &a.Custodians)
	return a, nil
}

// DeleteM365Authorization withdraws a task's authorization; collections
// already made stay as evidence.
func (d *DB) DeleteM365Authorization(taskID int64) error {
	_, err := d.Exec(`DELETE FROM task_m365_authorizations WHERE task_id = $1`, taskID)
	return err
}

// M365Collection is one collection run.
type M365Collection struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	UPN         string          `json:"upn"`
	From        time.Time       `json:"from"`
	To          time.Time       `json:"to"`
	Sources     []string        `json:"sources"`
	RequestedBy string          `json:"requested_by"`
	Status      string          `json:"status"`
	Dir         string          `json:"dir"`
	Progress    string          `json:"progress,omitempty"`
	Manifest    json.RawMessage `json:"manifest,omitempty"`
	Error       string          `json:"error,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
}

// CreateM365Collection records a running collection and returns it with its id.
func (d *DB) CreateM365Collection(c M365Collection) (M365Collection, error) {
	src, _ := json.Marshal(c.Sources)
	c.Status = M365CollectionRunning
	err := d.QueryRow(`
INSERT INTO task_m365_collections(task_id, upn, date_from, date_to, sources, requested_by, status)
VALUES ($1, $2, $3, $4, ARRAY(SELECT jsonb_array_elements_text($5::jsonb)), $6, 'running')
RETURNING id, started_at`, c.TaskID, c.UPN, c.From.UTC(), c.To.UTC(), string(src), c.RequestedBy).
		Scan(&c.ID, &c.StartedAt)
	return c, err
}

// SetM365CollectionDir records where the collection writes its files.
func (d *DB) SetM365CollectionDir(id int64, dir string) error {
	_, err := d.Exec(`UPDATE task_m365_collections SET dir = $2 WHERE id = $1`, id, dir)
	return err
}

// SetM365CollectionProgress records the current step of a running collection.
func (d *DB) SetM365CollectionProgress(id int64, progress string) error {
	if len(progress) > 500 {
		progress = progress[:500]
	}
	_, err := d.Exec(`UPDATE task_m365_collections SET progress = $2 WHERE id = $1 AND status = 'running'`, id, progress)
	return err
}

// FinishM365Collection records the outcome of a collection.
func (d *DB) FinishM365Collection(id int64, status string, manifest []byte, errText string) error {
	var m any
	if len(manifest) > 0 {
		m = string(manifest)
	}
	_, err := d.Exec(`
UPDATE task_m365_collections SET status = $2, manifest = $3::jsonb, error = $4, progress = '', finished_at = now()
WHERE id = $1`, id, status, m, errText)
	return err
}

// InterruptRunningM365Collections marks the collections a restart cut short.
func (d *DB) InterruptRunningM365Collections() (int64, error) {
	res, err := d.Exec(`
UPDATE task_m365_collections SET status = 'interrupted', error = 'the server restarted during the collection', progress = '', finished_at = now()
WHERE status = 'running'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const m365CollectionCols = `id, task_id, upn, date_from, date_to, array_to_json(sources)::text, requested_by, status, dir, progress,
COALESCE(manifest::text, ''), error, started_at, finished_at`

func scanM365Collection(sc interface{ Scan(...any) error }) (M365Collection, error) {
	var c M365Collection
	var src, manifest string
	err := sc.Scan(&c.ID, &c.TaskID, &c.UPN, &c.From, &c.To, &src, &c.RequestedBy, &c.Status, &c.Dir, &c.Progress,
		&manifest, &c.Error, &c.StartedAt, &c.FinishedAt)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal([]byte(src), &c.Sources)
	if manifest != "" {
		c.Manifest = json.RawMessage(manifest)
	}
	return c, nil
}

// M365Collections lists a task's collections, newest first.
func (d *DB) M365Collections(taskID int64) ([]M365Collection, error) {
	rows, err := d.Query(`SELECT `+m365CollectionCols+` FROM task_m365_collections WHERE task_id = $1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []M365Collection
	for rows.Next() {
		c, err := scanM365Collection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// M365CollectionByID returns one collection of a task.
func (d *DB) M365CollectionByID(taskID, id int64) (M365Collection, error) {
	return scanM365Collection(d.QueryRow(`SELECT `+m365CollectionCols+` FROM task_m365_collections WHERE task_id = $1 AND id = $2`, taskID, id))
}

// RunningM365Collections counts the collections in progress.
func (d *DB) RunningM365Collections() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM task_m365_collections WHERE status = 'running'`).Scan(&n)
	return n, err
}
