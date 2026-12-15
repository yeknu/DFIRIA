package m365

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testTenant = "11111111-2222-3333-4444-555555555555"
	testClient = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	custodian  = "director@contoso.com"
)

func testCreds(t *testing.T) (Credentials, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "DFIRIA collector test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pk8, _ := x509.MarshalPKCS8PrivateKey(key)
	return Credentials{
		TenantID: testTenant,
		ClientID: testClient,
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8})),
	}, cert
}

func TestParseCredentialsRejectsBadInput(t *testing.T) {
	c, _ := testCreds(t)
	other, _ := testCreds(t)
	cases := map[string]Credentials{
		"tenant":    {TenantID: "contoso.com", ClientID: c.ClientID, CertPEM: c.CertPEM, KeyPEM: c.KeyPEM},
		"client":    {TenantID: c.TenantID, ClientID: "x", CertPEM: c.CertPEM, KeyPEM: c.KeyPEM},
		"no cert":   {TenantID: c.TenantID, ClientID: c.ClientID, CertPEM: "junk", KeyPEM: c.KeyPEM},
		"no key":    {TenantID: c.TenantID, ClientID: c.ClientID, CertPEM: c.CertPEM, KeyPEM: ""},
		"mismatch":  {TenantID: c.TenantID, ClientID: c.ClientID, CertPEM: c.CertPEM, KeyPEM: other.KeyPEM},
		"encrypted": {TenantID: c.TenantID, ClientID: c.ClientID, CertPEM: c.CertPEM, KeyPEM: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"},
	}
	for name, cr := range cases {
		if _, err := ParseCredentials(cr); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseCredentials(c); err != nil {
		t.Fatalf("valid credentials refused: %v", err)
	}
	info, err := DescribeCertificate(c.CertPEM)
	if err != nil || info.SHA1 == "" || !strings.Contains(info.Subject, "DFIRIA") {
		t.Fatalf("describe: %+v %v", info, err)
	}
}

// fakeGraph is a minimal Graph + login endpoint.
type fakeGraph struct {
	t          *testing.T
	cert       *x509.Certificate
	srv        *httptest.Server
	tokens     atomic.Int32
	throttled  atomic.Bool
	auditPolls atomic.Int32
	mu         sync.Mutex
	paths      []string
}

func (f *fakeGraph) verifyAssertion(jwt string) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return fmt.Errorf("not a JWT")
	}
	var hdr map[string]string
	var cl map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(hb, &hdr)
	_ = json.Unmarshal(cb, &cl)
	sum := sha256.Sum256(f.cert.Raw)
	if hdr["alg"] != "PS256" || hdr["x5t#S256"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
		return fmt.Errorf("bad header %v", hdr)
	}
	wantAud := f.srv.URL + "/" + testTenant + "/oauth2/v2.0/token"
	if cl["aud"] != wantAud || cl["iss"] != testClient || cl["sub"] != testClient || cl["jti"] == "" {
		return fmt.Errorf("bad claims %v", cl)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPSS(f.cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
}

func (f *fakeGraph) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path+"?"+r.URL.RawQuery)
	f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		_ = r.ParseForm()
		if r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
			r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != f.srv.URL+"/.default" {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		if err := f.verifyAssertion(r.Form.Get("client_assertion")); err != nil {
			w.WriteHeader(401)
			fmt.Fprintf(w, `{"error":"invalid_client","error_description":%q}`, err.Error())
			return
		}
		f.tokens.Add(1)
		fmt.Fprint(w, `{"access_token":"tok-1","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok-1" {
		w.WriteHeader(401)
		return
	}
	q := r.URL.Query()
	p := r.URL.Path
	switch {
	case r.Method == "POST" && p == "/v1.0/security/auditLog/queries":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if fmt.Sprint(body["userPrincipalNameFilters"]) != "["+custodian+"]" {
			http.Error(w, "bad filter", 400)
			return
		}
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":"q1","status":"notStarted"}`)
	case p == "/v1.0/security/auditLog/queries/q1":
		if f.auditPolls.Add(1) < 3 {
			fmt.Fprint(w, `{"id":"q1","status":"running"}`)
			return
		}
		fmt.Fprint(w, `{"id":"q1","status":"succeeded","isRecordCountLimitExceeded":false}`)
	case p == "/v1.0/security/auditLog/queries/q1/records":
		if q.Get("$skiptoken") == "" {
			// First page: throttled once, then served with a nextLink.
			if !f.throttled.Swap(true) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
				return
			}
			fmt.Fprintf(w, `{"value":[{"id":"r1","operation":"FileDownloaded","userPrincipalName":%q},{"id":"r2","operation":"AnonymousLinkCreated"}],"@odata.nextLink":%q}`,
				custodian, f.srv.URL+"/v1.0/security/auditLog/queries/q1/records?$skiptoken=2")
			return
		}
		fmt.Fprint(w, `{"value":[{"id":"r3","operation":"Send"}]}`)
	case p == "/v1.0/auditLogs/signIns":
		if !strings.Contains(q.Get("$filter"), "userPrincipalName eq '"+custodian+"'") {
			http.Error(w, "bad filter", 400)
			return
		}
		fmt.Fprint(w, `{"value":[{"id":"s1","ipAddress":"203.0.113.7"}]}`)
	case p == "/beta/auditLogs/signIns":
		w.WriteHeader(403)
		fmt.Fprint(w, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}`)
	case p == "/v1.0/auditLogs/directoryAudits":
		// Both queries return the same audit: the collector must keep one.
		fmt.Fprint(w, `{"value":[{"id":"d1","activityDisplayName":"Update user"}]}`)
	case p == "/v1.0/users/"+custodian+"/mailFolders/inbox/messageRules":
		fmt.Fprint(w, `{"value":[{"id":"rule1","displayName":"fwd","actions":{"forwardTo":[{"emailAddress":{"address":"me@personal.example"}}]}}]}`)
	case p == "/v1.0/admin/exchange/tracing/messageTraces":
		fmt.Fprint(w, `{"value":[]}`)
	case p == "/v1.0/security/alerts_v2":
		fmt.Fprintf(w, `{"value":[{"id":"a1","title":"DLP","evidence":[{"userAccount":{"userPrincipalName":%q}}]},{"id":"a2","title":"other","evidence":[{"userAccount":{"userPrincipalName":"someone@contoso.com"}}]}]}`, strings.ToUpper(custodian))
	default:
		http.NotFound(w, r)
	}
}

func newFake(t *testing.T) (*fakeGraph, *Collector) {
	t.Helper()
	cr, cert := testCreds(t)
	f := &fakeGraph{t: t, cert: cert}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(f.srv.Close)
	s, err := ParseCredentials(cr)
	if err != nil {
		t.Fatal(err)
	}
	noSleep := func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	c := NewClient(s, WithEndpoints(f.srv.URL, f.srv.URL), WithHTTPClient(f.srv.Client()), WithClock(time.Now, noSleep))
	col := NewCollector(s, c)
	return f, col
}

func authorizedScope() Scope {
	now := time.Now()
	return Scope{Custodians: []string{"Director@Contoso.com"}, From: now.Add(-60 * 24 * time.Hour), To: now.Add(time.Hour)}
}

func TestCollectorEndToEnd(t *testing.T) {
	f, col := newFake(t)
	req := Request{UPN: "DIRECTOR@contoso.com", From: time.Now().Add(-30 * 24 * time.Hour), To: time.Now()}
	if err := req.Validate(authorizedScope(), time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "collection")
	m, err := col.Run(context.Background(), req, dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]SourceResult{}
	for _, s := range m.Sources {
		got[s.Source] = s
	}
	want := map[string]struct {
		status string
		n      int
	}{
		SourceAudit:           {"ok", 3},
		SourceSignIns:         {"ok", 1},
		SourceSignInsNonInter: {"forbidden", 0},
		SourceDirectoryAudits: {"ok", 1},
		SourceInboxRules:      {"ok", 1},
		SourceMessageTrace:    {"empty", 0},
		SourceAlerts:          {"ok", 1},
	}
	for src, w := range want {
		if got[src].Status != w.status || got[src].Records != w.n {
			t.Errorf("%s: status %s records %d, want %s %d (%s)", src, got[src].Status, got[src].Records, w.status, w.n, got[src].Error)
		}
	}
	if f.tokens.Load() != 1 {
		t.Errorf("token requested %d times, want 1 (cached)", f.tokens.Load())
	}
	if !f.throttled.Load() {
		t.Error("the 429 path was not exercised")
	}
	// Alerts about other people are not written.
	alerts, _ := os.ReadFile(filepath.Join(dir, "alerts.jsonl"))
	if strings.Contains(string(alerts), "someone@contoso.com") {
		t.Error("an alert about another user was written")
	}
	// Every file is in SHA256SUMS with the right hash.
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(sums)), "\n")
	ents, _ := os.ReadDir(dir)
	if len(lines) != len(ents)-1 {
		t.Errorf("SHA256SUMS has %d lines for %d files", len(lines), len(ents)-1)
	}
	for _, l := range lines {
		sum, name, _ := strings.Cut(l, "  ")
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != sum {
			t.Errorf("hash mismatch for %s", name)
		}
	}
	if got[SourceAudit].SHA256 == "" {
		t.Error("manifest lacks the audit file hash")
	}
	// The call log names paths and parameters, never the custodian or a token.
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	if strings.Contains(strings.ToLower(string(calls)), custodian) && !strings.Contains(string(calls), "/users/") {
		t.Error("call log repeats the custodian in a query")
	}
	if strings.Contains(string(calls), "tok-1") || !strings.Contains(string(calls), "429") {
		t.Errorf("call log content unexpected:\n%s", calls)
	}
	if _, err := col.Run(context.Background(), req, dir); err == nil {
		t.Error("a second run into the same directory was accepted")
	}
}

func TestRequestScopeIsEnforced(t *testing.T) {
	sc := authorizedScope()
	now := time.Now()
	bad := []Request{
		{UPN: "other@contoso.com", From: now.Add(-time.Hour), To: now},
		{UPN: "director", From: now.Add(-time.Hour), To: now},
		{UPN: custodian, From: now.Add(-90 * 24 * time.Hour), To: now},
		{UPN: custodian, From: now, To: now.Add(-time.Hour)},
		{UPN: custodian, From: now.Add(-time.Hour), To: now, Sources: []string{"mailbox_content"}},
	}
	for i, r := range bad {
		if err := r.Validate(sc, now); err == nil {
			t.Errorf("request %d accepted: %+v", i, r)
		}
	}
	ok := Request{UPN: custodian, From: now.Add(-time.Hour), To: now}
	if err := ok.Validate(sc, now); err != nil || len(ok.Sources) != len(AllSources) {
		t.Fatalf("valid request: %v %v", err, ok.Sources)
	}
}

func TestNextLinkMustStayOnGraph(t *testing.T) {
	_, col := newFake(t)
	if _, err := col.Client.resolve("https://evil.example/v1.0/x"); err == nil {
		t.Fatal("foreign nextLink accepted")
	}
}

func TestTokenErrorIsReadable(t *testing.T) {
	cr, _ := testCreds(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS700027: Client assertion failed signature validation.\r\nTrace ID: x"}`)
	}))
	defer srv.Close()
	s, _ := ParseCredentials(cr)
	c := NewClient(s, WithEndpoints(srv.URL, srv.URL), WithHTTPClient(srv.Client()))
	err := c.Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "AADSTS700027") || strings.Contains(err.Error(), "Trace ID") {
		t.Fatalf("unexpected error: %v", err)
	}
}
