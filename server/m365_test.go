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

// The Microsoft 365 routes (DFIRIA): the private key is stored but never
// returned, the authorization is validated, and the agents' tool refuses to
// collect until the operator has recorded one.
func TestM365ConfigAuthorizationAndTool(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	if s.m365 == nil {
		t.Fatal("the connector runner was not set up")
	}
	t.Cleanup(func() { _ = s.m.PG().DeleteM365Config() })

	resp := request("GET", "/api/m365/config", "")
	if resp.Code != 200 || strings.Contains(resp.Body.String(), `"configured":true`) {
		t.Fatalf("initial config: %d %s", resp.Code, resp.Body.String())
	}
	cert, key := m365TestCert(t)
	body, _ := json.Marshal(map[string]string{
		"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"certificate": cert, "private_key": key,
	})
	resp = request("PUT", "/api/m365/config", string(body))
	if resp.Code != 200 {
		t.Fatalf("save config: %d %s", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), "PRIVATE KEY") || !strings.Contains(resp.Body.String(), `"configured":true`) {
		t.Fatalf("config view: %s", resp.Body.String())
	}
	// A key that does not match the certificate is refused and nothing changes.
	_, otherKey := m365TestCert(t)
	bad, _ := json.Marshal(map[string]string{
		"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"certificate": cert, "private_key": otherKey,
	})
	if resp = request("PUT", "/api/m365/config", string(bad)); resp.Code != 400 {
		t.Fatalf("mismatched key accepted: %d", resp.Code)
	}
	resp = request("GET", "/api/m365/config", "")
	if strings.Contains(resp.Body.String(), "PRIVATE KEY") || !strings.Contains(resp.Body.String(), `"private_key_set":true`) {
		t.Fatalf("config after refusal: %s", resp.Body.String())
	}

	resp = request("POST", "/api/tasks", `{"description":"m365 route test","goal":"Establish whether the sales director exfiltrated company files via Microsoft 365."}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", resp.Code, resp.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Body.Bytes(), &created)
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = 'm365 route test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = 'm365 route test'`)
	})
	task := s.m.ResolveTask(created.ID)
	if task == nil || task.Store == nil {
		t.Fatal("task store not available")
	}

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
		!strings.Contains(out, "no Microsoft 365 authorization") {
		t.Fatalf("collect without authorization: %v %s", isErr, out)
	}

	base := fmt.Sprintf("/api/tasks/%s/m365", created.ID)
	if resp = request("GET", base+"/authorization", ""); resp.Code != 200 || strings.TrimSpace(resp.Body.String()) != "null" {
		t.Fatalf("empty authorization: %d %s", resp.Code, resp.Body.String())
	}
	if resp = request("PUT", base+"/authorization", `{"custodians":["director"],"from":"2026-09-01","to":"2026-12-01","authorized_by":"Legal"}`); resp.Code != 400 {
		t.Fatalf("invalid custodian accepted: %d", resp.Code)
	}
	resp = request("PUT", base+"/authorization", `{"custodians":["Director@Contoso.com"],"from":"2026-09-01","to":"2026-12-01","authorized_by":"Client legal","legal_basis":"ref 117"}`)
	if resp.Code != 200 || !strings.Contains(resp.Body.String(), `"director@contoso.com"`) {
		t.Fatalf("save authorization: %d %s", resp.Code, resp.Body.String())
	}
	// Now the tool refuses only what is outside the authorization.
	if out, isErr := callTool("m365_collect", `{"upn":"other@contoso.com","from":"2026-11-01","to":"2026-11-30"}`); !isErr ||
		!strings.Contains(out, "not an authorized custodian") {
		t.Fatalf("collect for another account: %v %s", isErr, out)
	}
	out, isErr := callTool("m365_collection_status", `{}`)
	if isErr || !strings.Contains(out, "director@contoso.com") {
		t.Fatalf("status: %v %s", isErr, out)
	}
	if resp = request("GET", base+"/collections", ""); resp.Code != 200 || strings.TrimSpace(resp.Body.String()) != "[]" {
		t.Fatalf("collections: %d %s", resp.Code, resp.Body.String())
	}
}
