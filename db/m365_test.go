package db

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNormalizeM365Authorization(t *testing.T) {
	now := time.Now()
	ok := M365Authorization{
		Custodians:   []string{" Director@Contoso.com ", "director@contoso.com", ""},
		From:         now.Add(-48 * time.Hour),
		To:           now,
		AuthorizedBy: "  Client legal (ref. 2026-117) ",
	}
	a, err := NormalizeM365Authorization(ok)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Custodians) != 1 || a.Custodians[0] != "director@contoso.com" || a.AuthorizedBy != "Client legal (ref. 2026-117)" {
		t.Fatalf("not normalized: %+v", a)
	}
	bad := map[string]M365Authorization{
		"no custodian":  {From: ok.From, To: ok.To, AuthorizedBy: "x"},
		"not an upn":    {Custodians: []string{"director"}, From: ok.From, To: ok.To, AuthorizedBy: "x"},
		"quote":         {Custodians: []string{"a'b@contoso.com"}, From: ok.From, To: ok.To, AuthorizedBy: "x"},
		"no authorizer": {Custodians: []string{"a@contoso.com"}, From: ok.From, To: ok.To},
		"reversed":      {Custodians: []string{"a@contoso.com"}, From: ok.To, To: ok.From, AuthorizedBy: "x"},
	}
	for name, in := range bad {
		if _, err := NormalizeM365Authorization(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestM365AuthorizationAndCollections(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("m365 test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	if _, err := d.M365AuthorizationFor(task.ID); !errors.Is(err, ErrM365NotAuthorized) {
		t.Fatalf("no authorization yet: %v", err)
	}
	from := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a, err := d.SetM365Authorization(M365Authorization{
		TaskID: task.ID, Custodians: []string{"Director@Contoso.com", "assistant@contoso.com"},
		From: from, To: to, AuthorizedBy: "Client HR director", LegalBasis: "Internal investigation procedure IP-04",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.M365AuthorizationFor(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Custodians) != 2 || got.Custodians[0] != "director@contoso.com" || !got.From.Equal(from) || !got.To.Equal(to) ||
		got.LegalBasis != a.LegalBasis {
		t.Fatalf("round trip: %+v", got)
	}
	// Replacing keeps one row.
	if _, err := d.SetM365Authorization(M365Authorization{TaskID: task.ID, Custodians: []string{"director@contoso.com"},
		From: from, To: to, AuthorizedBy: "Client HR director"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.M365AuthorizationFor(task.ID); len(got.Custodians) != 1 {
		t.Fatalf("replace: %+v", got)
	}

	c, err := d.CreateM365Collection(M365Collection{TaskID: task.ID, UPN: "director@contoso.com", From: from, To: to,
		Sources: []string{"audit", "signins"}, RequestedBy: "worker-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetM365CollectionDir(c.ID, "c1-x"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetM365CollectionProgress(c.ID, "collecting audit"); err != nil {
		t.Fatal(err)
	}
	if n, err := d.RunningM365Collections(); err != nil || n < 1 {
		t.Fatalf("running: %d %v", n, err)
	}
	if err := d.FinishM365Collection(c.ID, M365CollectionDone, []byte(`{"sources":[{"source":"audit","status":"ok"}]}`), ""); err != nil {
		t.Fatal(err)
	}
	list, err := d.M365Collections(task.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
	g := list[0]
	if g.Status != M365CollectionDone || g.Dir != "c1-x" || g.Progress != "" || g.FinishedAt == nil ||
		len(g.Sources) != 2 || !strings.Contains(string(g.Manifest), `"audit"`) {
		t.Fatalf("collection: %+v", g)
	}
	if _, err := d.M365CollectionByID(task.ID+1000000, c.ID); err == nil {
		t.Fatal("a collection was returned for another task")
	}

	// A restart marks running collections interrupted.
	c2, err := d.CreateM365Collection(M365Collection{TaskID: task.ID, UPN: "director@contoso.com", From: from, To: to, Sources: []string{"audit"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.InterruptRunningM365Collections(); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.M365CollectionByID(task.ID, c2.ID); g.Status != M365CollectionInterrupted {
		t.Fatalf("not interrupted: %+v", g)
	}
	if err := d.DeleteM365Authorization(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.M365AuthorizationFor(task.ID); !errors.Is(err, ErrM365NotAuthorized) {
		t.Fatal("authorization not deleted")
	}
}

func TestM365PrivateKeyIsEncryptedAtRest(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteM365Config() })
	const key = "-----BEGIN PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----"
	if err := d.SaveM365Config("11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "CERT", key); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, SettingM365PrivateKey).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, secretPrefix) || strings.Contains(raw, "MIIfake") {
		t.Fatalf("private key stored in clear: %q", raw)
	}
	// An empty key on save keeps the stored one.
	if err := d.SaveM365Config("11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "CERT2", ""); err != nil {
		t.Fatal(err)
	}
	c, err := d.M365Credentials()
	if err != nil {
		t.Fatal(err)
	}
	if c.KeyPEM != key || !c.KeySet || c.CertPEM != "CERT2" {
		t.Fatalf("credentials: key kept=%v set=%v cert=%q", c.KeyPEM == key, c.KeySet, c.CertPEM)
	}
}
