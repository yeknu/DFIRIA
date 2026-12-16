package db

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeClientDomains(t *testing.T) {
	got, err := NormalizeClientDomains([]string{" Contoso.com ", "@contoso.com", "eu.Contoso.com.", ""})
	if err != nil || len(got) != 2 || got[0] != "contoso.com" || got[1] != "eu.contoso.com" {
		t.Fatalf("normalize: %v %v", got, err)
	}
	for _, bad := range []string{"localhost", "a b.com", "*.contoso.com", "x@y.com"} {
		if _, err := NormalizeClientDomains([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	c := Client{Domains: []string{"contoso.com"}}
	if !c.ClientOwnsDomain("contoso.com") || !c.ClientOwnsDomain("eu.contoso.com") || c.ClientOwnsDomain("notcontoso.com") || c.ClientOwnsDomain("contoso.com.evil.io") {
		t.Fatal("domain ownership")
	}
	if DomainOf("Director@Contoso.COM") != "contoso.com" {
		t.Fatal("DomainOf")
	}
}

// Two clients, one access each: an access can only be granted to and used by
// a task of its own client, whatever path the request takes.
func TestClientAccessIsolation(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	stamp := fmt.Sprint(time.Now().UnixNano())
	prof, err := d.SaveProfile(&LLMProfile{Name: "client-test-" + stamp, Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, prof) })

	a, err := d.CreateClient(ClientInput{Name: "Contoso " + stamp, Domains: []string{"contoso.com"}, AllowedLLMProfileIDs: []int64{prof}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateClient(ClientInput{Name: "Fabrikam " + stamp, Domains: []string{"fabrikam.com"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM companies WHERE id = ANY($1)`, []int64{a.ID, b.ID}) })
	if _, err := d.CreateClient(ClientInput{Name: a.Name}); err == nil {
		t.Fatal("duplicate client name accepted")
	}
	if err := a.CheckClientModels([]int64{prof}); err != nil {
		t.Fatalf("approved model refused: %v", err)
	}
	if err := a.CheckClientModels([]int64{prof + 100000}); !errors.Is(err, ErrModelNotApproved) {
		t.Fatalf("unapproved model accepted: %v", err)
	}
	if err := b.CheckClientModels([]int64{prof}); !errors.Is(err, ErrClientNoModels) {
		t.Fatalf("client without approved models: %v", err)
	}

	accA, err := d.CreateAccess(AccessInput{ClientID: a.ID, Type: "m365", Name: "Tenant", Config: map[string]string{"tenant_id": "x"},
		Secret: map[string]string{"private_key": "KEY-A-plain"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	accB, err := d.CreateAccess(AccessInput{ClientID: b.ID, Type: "m365", Name: "Tenant",
		Secret: map[string]string{"private_key": "KEY-B-plain"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Secrets are sealed at rest and not part of the normal view.
	var raw string
	if err := d.QueryRow(`SELECT secret FROM client_accesses WHERE id=$1`, accA.ID).Scan(&raw); err != nil || !isEncrypted(raw) || strings.Contains(raw, "KEY-A") {
		t.Fatalf("secret not sealed: %q %v", raw, err)
	}
	if len(accA.SecretFields) != 1 || accA.SecretFields[0] != "private_key" {
		t.Fatalf("secret fields: %v", accA.SecretFields)
	}
	// An update without the secret keeps it.
	if _, err := d.UpdateAccess(accA.ID, AccessInput{Name: "Tenant", Config: map[string]string{"tenant_id": "y"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, sec, err := d.AccessWithSecret(accA.ID); err != nil || sec["private_key"] != "KEY-A-plain" {
		t.Fatalf("secret kept: %v %v", sec, err)
	}

	task, err := d.CreateTask("client isolation "+stamp, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.GrantTaskAccess(task.ID, accA.ID); !errors.Is(err, ErrTaskHasNoClient) {
		t.Fatalf("grant to a task without client: %v", err)
	}
	if err := d.SetTaskClient(task.ID, &a.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.GrantTaskAccess(task.ID, accA.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.GrantTaskAccess(task.ID, accB.ID); !errors.Is(err, ErrAccessOtherClient) {
		t.Fatalf("access of another client granted: %v", err)
	}
	// Even a raw insert that lies about the client is refused by the keys.
	if _, err := d.Exec(`INSERT INTO task_client_accesses(task_id, access_id, company_id) VALUES ($1,$2,$3)`, task.ID, accB.ID, a.ID); err == nil {
		t.Fatal("raw grant across clients accepted (access key)")
	}
	if _, err := d.Exec(`INSERT INTO task_client_accesses(task_id, access_id, company_id) VALUES ($1,$2,$3)`, task.ID, accB.ID, b.ID); err == nil {
		t.Fatal("raw grant across clients accepted (task key)")
	}

	if _, sec, cl, err := d.UseTaskAccess(task.ID, accA.ID); err != nil || sec["private_key"] != "KEY-A-plain" || cl.ID != a.ID {
		t.Fatalf("use granted access: %v", err)
	}
	if _, _, _, err := d.UseTaskAccess(task.ID, accB.ID); !errors.Is(err, ErrAccessNotGranted) {
		t.Fatalf("use of a non-granted access: %v", err)
	}
	// The task's client cannot change while it holds grants.
	if err := d.SetTaskClient(task.ID, &b.ID); err == nil {
		t.Fatal("client changed with accesses granted")
	}
	// A disabled access cannot be used.
	if _, err := d.UpdateAccess(accA.ID, AccessInput{Name: "Tenant", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := d.UseTaskAccess(task.ID, accA.ID); !errors.Is(err, ErrAccessDisabled) {
		t.Fatalf("disabled access used: %v", err)
	}
	list, err := d.TaskAccesses(task.ID)
	if err != nil || len(list) != 1 || list[0].ID != accA.ID {
		t.Fatalf("task accesses: %v %v", list, err)
	}
	if err := d.RevokeTaskAccess(task.ID, accA.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTaskClient(task.ID, &b.ID); err != nil {
		t.Fatalf("client change after revoking: %v", err)
	}
	d.RecordAccessUse(accA.ID, a.ID, task.ID, "worker-1", "m365_collect", false, "test")
	if log, err := d.AccessUsageLog(accA.ID, 10); err != nil || len(log) != 1 || log[0].Action != "m365_collect" {
		t.Fatalf("usage log: %v %v", log, err)
	}
}
