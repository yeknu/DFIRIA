package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// MaxConcurrent bounds the collections running at once: Purview allows about
// 50 queued audit queries per tenant and the sign-in API 5 requests per 10 s.
const MaxConcurrent = 2

// Runner starts collections for tasks in the background, inside the server.
type Runner struct {
	DB      *db.DB
	DataDir string
	// MakeDir creates an evidence directory below DataDir; Share makes its
	// files readable (not writable) by the agents. Nil: os.MkdirAll and 0644.
	MakeDir func(base, dir string) error
	Share   func(dir string) error
	// Done is called when a collection ends (the server notifies the task).
	Done func(c db.M365Collection)
	// Options are applied to every Graph client (tests point them at a fake).
	Options []Option

	ctx  context.Context
	mu   sync.Mutex
	busy int
}

// NewRunner returns a runner whose collections stop when ctx ends.
func NewRunner(ctx context.Context, d *db.DB, dataDir string) *Runner {
	return &Runner{DB: d, DataDir: dataDir, ctx: ctx}
}

// EvidenceDir is the directory of a collection: tasks/<id>/evidence/m365/<dir>.
func EvidenceDir(dataDir string, taskID int64, dir string) string {
	return filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10), "evidence", "m365", dir)
}

// RelativeToRunDir is the path an agent uses from its run directory
// (tasks/<id>/<run>), in the main image and in the sandbox alike.
func RelativeToRunDir(dir string) string { return "../evidence/m365/" + dir }

// SignerFromAccess builds the signer of a client access of type m365: config
// carries tenant_id, client_id and certificate, secret the private_key.
func SignerFromAccess(cfg, secret map[string]string) (*Signer, error) {
	return ParseCredentials(Credentials{
		TenantID: cfg["tenant_id"], ClientID: cfg["client_id"], CertPEM: cfg["certificate"], KeyPEM: secret["private_key"],
	})
}

// Start checks, at the time of the request, that the access is granted to the
// task and belongs to the task's client, that the account is in one of that
// client's domains and inside the authorization recorded for the task, and
// starts the collection in the background. Every attempt is recorded in the
// access usage log.
func (r *Runner) Start(taskID, accessID int64, req Request, requestedBy string) (c db.M365Collection, err error) {
	var clientID int64
	defer func() {
		detail := req.UPN
		if err != nil {
			detail += ": " + err.Error()
		} else {
			detail += fmt.Sprintf(" (collection #%d)", c.ID)
		}
		r.DB.RecordAccessUse(accessID, clientID, taskID, requestedBy, "m365_collect", err == nil, detail)
	}()
	acc, secret, client, err := r.DB.UseTaskAccess(taskID, accessID)
	clientID = client.ID
	if err != nil {
		return c, err
	}
	if acc.Type != "m365" {
		return c, fmt.Errorf("access #%d is a %s access, not Microsoft 365", accessID, acc.Type)
	}
	auth, err := r.DB.M365AuthorizationFor(taskID)
	if err != nil {
		return c, err
	}
	if err = req.Validate(Scope{Custodians: auth.Custodians, From: auth.From, To: auth.To}, time.Now()); err != nil {
		return c, err
	}
	if len(client.Domains) == 0 {
		return c, fmt.Errorf("client %s has no domains recorded: add them on the Accesses page before collecting", client.Name)
	}
	if !client.ClientOwnsDomain(db.DomainOf(req.UPN)) {
		return c, fmt.Errorf("%s is not in a domain of client %s (%s)", req.UPN, client.Name, strings.Join(client.Domains, ", "))
	}
	signer, err := SignerFromAccess(acc.Config, secret)
	if err != nil {
		return c, fmt.Errorf("access #%d: %w", accessID, err)
	}
	r.mu.Lock()
	if r.busy >= MaxConcurrent {
		r.mu.Unlock()
		return c, fmt.Errorf("%d Microsoft 365 collections are already running: wait for one to finish", MaxConcurrent)
	}
	r.busy++
	r.mu.Unlock()
	release := func() { r.mu.Lock(); r.busy--; r.mu.Unlock() }

	c, err = r.DB.CreateM365Collection(db.M365Collection{
		TaskID: taskID, AccessID: accessID, UPN: req.UPN, From: req.From, To: req.To, Sources: req.Sources, RequestedBy: requestedBy,
	})
	if err != nil {
		release()
		return c, err
	}
	c.Dir = fmt.Sprintf("c%d-%s", c.ID, time.Now().UTC().Format("20060102T150405Z"))
	if err := r.DB.SetM365CollectionDir(c.ID, c.Dir); err != nil {
		release()
		_ = r.DB.FinishM365Collection(c.ID, db.M365CollectionFailed, nil, err.Error())
		return c, err
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		defer release()
		r.run(ctx, signer, c, req)
	}()
	return c, nil
}

func (r *Runner) run(ctx context.Context, signer *Signer, c db.M365Collection, req Request) {
	dir := EvidenceDir(r.DataDir, c.TaskID, c.Dir)
	status, errText := db.M365CollectionDone, ""
	var manifest []byte
	defer func() {
		if rec := recover(); rec != nil {
			status, errText = db.M365CollectionFailed, fmt.Sprint("collector panic: ", rec)
		}
		if err := r.DB.FinishM365Collection(c.ID, status, manifest, errText); err != nil {
			slog.Error("[m365] record collection end", "id", c.ID, "err", err)
		}
		if r.Done != nil {
			if got, err := r.DB.M365CollectionByID(c.TaskID, c.ID); err == nil {
				r.Done(got)
			}
		}
	}()
	if err := r.makeDir(dir); err != nil {
		status, errText = db.M365CollectionFailed, "evidence directory: "+err.Error()
		return
	}
	col := NewCollector(signer, NewClient(signer, r.Options...))
	col.Progress = func(s string) { _ = r.DB.SetM365CollectionProgress(c.ID, s) }
	m, err := col.Run(ctx, req, dir)
	if m != nil {
		manifest, _ = json.Marshal(m)
	}
	if shareErr := r.share(dir); shareErr != nil && err == nil {
		err = fmt.Errorf("share evidence with the agents: %w", shareErr)
	}
	switch {
	case err != nil && errors.Is(err, context.Canceled):
		status, errText = db.M365CollectionInterrupted, "the server stopped during the collection"
	case err != nil:
		status, errText = db.M365CollectionFailed, err.Error()
	case m != nil && allSourcesFailed(m):
		status, errText = db.M365CollectionFailed, "no source could be collected: see the manifest"
	}
}

func allSourcesFailed(m *Manifest) bool {
	for _, s := range m.Sources {
		if s.Status == "ok" || s.Status == "empty" || s.Status == "partial" {
			return false
		}
	}
	return len(m.Sources) > 0
}

func (r *Runner) makeDir(dir string) error {
	if r.MakeDir != nil {
		return r.MakeDir(r.DataDir, dir)
	}
	return os.MkdirAll(dir, 0o755)
}

func (r *Runner) share(dir string) error {
	if r.Share != nil {
		return r.Share(dir)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Type().IsRegular() {
			if err := os.Chmod(filepath.Join(dir, e.Name()), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
