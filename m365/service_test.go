package m365

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func openServicePG(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { pg.Close() })
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("init secrets: %v", err)
	}
	return pg
}

func TestRunnerCollectsInsideTheAuthorization(t *testing.T) {
	pg := openServicePG(t)
	cr, cert := testCreds(t)
	f := &fakeGraph{t: t, cert: cert}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(f.srv.Close)

	t.Cleanup(func() { _ = pg.DeleteM365Config() })
	if err := pg.SaveM365Config(cr.TenantID, cr.ClientID, cr.CertPEM, cr.KeyPEM); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("m365 runner test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	dataDir := t.TempDir()
	r := NewRunner(context.Background(), pg, dataDir)
	noSleep := func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	r.Options = []Option{WithEndpoints(f.srv.URL, f.srv.URL), WithHTTPClient(f.srv.Client()), WithClock(time.Now, noSleep)}
	done := make(chan db.M365Collection, 1)
	r.Done = func(c db.M365Collection) { done <- c }

	now := time.Now().UTC()
	req := Request{UPN: custodian, From: now.Add(-20 * 24 * time.Hour), To: now}

	// Without an authorization nothing starts.
	if _, err := r.Start(task.ID, req, "worker-1"); !errors.Is(err, db.ErrM365NotAuthorized) {
		t.Fatalf("started without authorization: %v", err)
	}
	if _, err := pg.SetM365Authorization(db.M365Authorization{
		TaskID: task.ID, Custodians: []string{custodian}, From: now.Add(-30 * 24 * time.Hour), To: now.Add(time.Hour),
		AuthorizedBy: "Client legal",
	}); err != nil {
		t.Fatal(err)
	}
	// Another account or a range outside the authorization is refused.
	if _, err := r.Start(task.ID, Request{UPN: "someone@contoso.com", From: req.From, To: req.To}, "worker-1"); err == nil {
		t.Fatal("collection of a non-authorized account started")
	}
	if _, err := r.Start(task.ID, Request{UPN: custodian, From: now.Add(-60 * 24 * time.Hour), To: now}, "worker-1"); err == nil {
		t.Fatal("collection outside the authorized range started")
	}

	c, err := r.Start(task.ID, req, "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	var got db.M365Collection
	select {
	case got = <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("collection did not finish")
	}
	if got.ID != c.ID || got.Status != db.M365CollectionDone || len(got.Manifest) == 0 {
		t.Fatalf("collection: %+v", got)
	}
	dir := EvidenceDir(dataDir, task.ID, c.Dir)
	for _, name := range []string{"manifest.json", "SHA256SUMS", "calls.log", "audit.jsonl", "signins.jsonl"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// Without an executor identity the files are shared world-readable.
		if st.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %v, want 0644", name, st.Mode().Perm())
		}
	}
	if RelativeToRunDir(c.Dir) != "../evidence/m365/"+c.Dir {
		t.Fatal("relative path")
	}
}
