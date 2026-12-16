package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func m365TestCert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "DFIRIA route test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk8, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8}))
}

// Clients and accesses (DFIRIA): secrets are stored but never returned, an
// access is only granted to and used by a task of its own client, custodians
// must be in the client's domains, and the agents' tools work only on what the
// operator granted and authorized.
func TestClientAccessesAndM365Tools(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	if s.m365 == nil {
		t.Fatal("the connector runner was not set up")
	}
	stamp := fmt.Sprint(time.Now().UnixNano())
	mustJSON := func(method, path string, body any, want int, out any) string {
		t.Helper()
		b, _ := json.Marshal(body)
		resp := request(method, path, string(b))
		if resp.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, resp.Code, want, resp.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(resp.Body.Bytes(), out); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
		}
		return resp.Body.String()
	}

	var contoso, fabrikam db.Client
	mustJSON("POST", "/api/clients", map[string]any{"name": "Contoso " + stamp, "domains": []string{"contoso.com"}}, 200, &contoso)
	mustJSON("POST", "/api/clients", map[string]any{"name": "Fabrikam " + stamp, "domains": []string{"fabrikam.com"}}, 200, &fabrikam)
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM companies WHERE id = ANY($1)`, []int64{contoso.ID, fabrikam.ID})
	})

	cert, key := m365TestCert(t)
	values := map[string]string{"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"certificate": cert, "private_key": key}
	var acc, other db.Access
	out := mustJSON("POST", "/api/accesses", map[string]any{"client_id": contoso.ID, "type": "m365", "name": "Tenant", "values": values}, 200, &acc)
	if strings.Contains(out, "PRIVATE KEY") || len(acc.SecretFields) != 1 {
		t.Fatalf("access view leaks or lacks secret state: %s", out)
	}
	mustJSON("POST", "/api/accesses", map[string]any{"client_id": fabrikam.ID, "type": "m365", "name": "Tenant", "values": values}, 200, &other)
	// A key that does not match the certificate is refused.
	_, otherKey := m365TestCert(t)
	bad := map[string]string{}
	for k, v := range values {
		bad[k] = v
	}
	bad["private_key"] = otherKey
	mustJSON("POST", "/api/accesses", map[string]any{"client_id": contoso.ID, "type": "m365", "name": "Bad", "values": bad}, 400, nil)
	// Updating without the key keeps it.
	keep := map[string]string{"tenant_id": values["tenant_id"], "client_id": values["client_id"], "certificate": cert}
	mustJSON("PUT", fmt.Sprintf("/api/accesses/%d", acc.ID), map[string]any{"name": "Tenant", "values": keep}, 200, nil)
	if out := mustJSON("GET", fmt.Sprintf("/api/accesses?client_id=%d", contoso.ID), nil, 200, nil); strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("access list leaks the key")
	}

	resp := request("POST", "/api/tasks", `{"description":"client access route test `+stamp+`","goal":"Establish whether the sales director exfiltrated company files via Microsoft 365."}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", resp.Code, resp.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Body.Bytes(), &created)
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = $1`, "client access route test "+stamp)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = $1`, "client access route test "+stamp)
	})
	task := s.m.ResolveTask(created.ID)
	if task == nil || task.Store == nil {
		t.Fatal("task store not available")
	}
	base := "/api/tasks/" + created.ID
	// No client yet: nothing can be granted.
	mustJSON("POST", base+"/accesses", map[string]any{"access_id": acc.ID}, 400, nil)
	mustJSON("PUT", base+"/client", map[string]any{"client_id": contoso.ID}, 200, nil)

	callTool := func(name, input string) (string, bool) {
		t.Helper()
		for _, tool := range agent.NewToolSet(task.Store, "worker").WorkerTools() {
			if tool.Name() == name {
				res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
				if err != nil {
					t.Fatal(err)
				}
				return operatorToolText(res), res.IsError
			}
		}
		t.Fatalf("worker has no tool %s", name)
		return "", false
	}
	if out, isErr := callTool("m365_collect", `{"upn":"director@contoso.com","from":"2026-11-01","to":"2026-11-30"}`); !isErr ||
		!strings.Contains(out, "no Microsoft 365 access is granted") {
		t.Fatalf("collect without a granted access: %v %s", isErr, out)
	}
	// The other client's access cannot be granted, nor used by id.
	mustJSON("POST", base+"/accesses", map[string]any{"access_id": other.ID}, 400, nil)
	if out, isErr := callTool("m365_collect", fmt.Sprintf(`{"access_id":%d,"upn":"director@contoso.com","from":"2026-11-01","to":"2026-11-30"}`, other.ID)); !isErr ||
		!strings.Contains(out, "not granted") {
		t.Fatalf("collect with another client's access: %v %s", isErr, out)
	}
	var view taskClientView
	mustJSON("POST", base+"/accesses", map[string]any{"access_id": acc.ID}, 200, &view)
	if view.Client == nil || view.Client.ID != contoso.ID || len(view.Granted) != 1 || view.Granted[0].ID != acc.ID {
		t.Fatalf("task client view: %+v", view)
	}
	// The client cannot change while accesses are granted.
	mustJSON("PUT", base+"/client", map[string]any{"client_id": fabrikam.ID}, 400, nil)

	out, isErr := callTool("list_accesses", `{}`)
	if isErr || !strings.Contains(out, "Contoso "+stamp) || !strings.Contains(out, `"Tenant"`) || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "Fabrikam") {
		t.Fatalf("list_accesses: %v %s", isErr, out)
	}
	if out, isErr := callTool("m365_collect", `{"upn":"director@contoso.com","from":"2026-11-01","to":"2026-11-30"}`); !isErr ||
		!strings.Contains(out, "no Microsoft 365 authorization") {
		t.Fatalf("collect without authorization: %v %s", isErr, out)
	}
	mustJSON("PUT", base+"/m365/authorization", map[string]any{"custodians": []string{"someone@fabrikam.com"}, "from": "2026-09-01", "to": "2026-12-01", "authorized_by": "Legal"}, 400, nil)
	mustJSON("PUT", base+"/m365/authorization", map[string]any{"custodians": []string{"Director@Contoso.com"}, "from": "2026-09-01", "to": "2026-12-01", "authorized_by": "Client legal", "legal_basis": "ref 117"}, 200, nil)
	if out, isErr := callTool("m365_collect", `{"upn":"other@contoso.com","from":"2026-11-01","to":"2026-11-30"}`); !isErr ||
		!strings.Contains(out, "not an authorized custodian") {
		t.Fatalf("collect for another account: %v %s", isErr, out)
	}
	if out, isErr := callTool("m365_collection_status", `{}`); isErr || !strings.Contains(out, "director@contoso.com") {
		t.Fatalf("status: %v %s", isErr, out)
	}
	var usage []db.AccessUsage
	mustJSON("GET", fmt.Sprintf("/api/accesses/%d/usage", acc.ID), nil, 200, &usage)
	if len(usage) < 3 {
		t.Fatalf("usage log too short: %+v", usage)
	}
}

// A task of a client only accepts LLM profiles approved for that client.
func TestClientApprovedModels(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	pg := s.m.PG()
	ok, err := pg.SaveProfile(&db.LLMProfile{Name: "approved-" + stamp, Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	notOK, err := pg.SaveProfile(&db.LLMProfile{Name: "other-" + stamp, Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id = ANY($1)`, []int64{ok, notOK}) })
	c, err := pg.CreateClient(db.ClientInput{Name: "Models " + stamp, Domains: []string{"contoso.com"}, AllowedLLMProfileIDs: []int64{ok}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, c.ID) })
	body := func(profiles string) string {
		return fmt.Sprintf(`{"description":"models test %s","goal":"Investigate the suspected incident on the client's Microsoft 365 tenant.","client_id":%d,"llm_profile_ids":%s}`, stamp, c.ID, profiles)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tasks WHERE description = $1`, "models test "+stamp) })
	if resp := request("POST", "/api/tasks", body(fmt.Sprintf("[%d]", notOK))); resp.Code != 400 || !strings.Contains(resp.Body.String(), "not approved") {
		t.Fatalf("unapproved model accepted: %d %s", resp.Code, resp.Body.String())
	}
	if resp := request("POST", "/api/tasks", body("[]")); resp.Code != 400 {
		t.Fatalf("client task without explicit models accepted: %d %s", resp.Code, resp.Body.String())
	}
}
