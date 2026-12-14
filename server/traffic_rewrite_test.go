package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

const rewriteAPI = "/api/traffic/rewrite-rules"

// cleanRewriteRules removes the rules of these tests, now and at the end, and
// skips when the table holds other rules: the limit test counts rows.
func cleanRewriteRules(t *testing.T, pg *db.DB) {
	t.Helper()
	clean := func() { pg.Exec(`DELETE FROM traffic_rewrite_rules WHERE name LIKE 't-rwapi-%'`) }
	clean()
	t.Cleanup(clean)
	var others int
	if err := pg.QueryRow(`SELECT count(*) FROM traffic_rewrite_rules`).Scan(&others); err != nil {
		t.Fatal(err)
	}
	if others > 0 {
		t.Skipf("traffic_rewrite_rules holds %d rule(s) that are not test fixtures — skipping", others)
	}
}

// rewriteServer is a server with an open traffic store whose proxy does not
// listen. request sends an authenticated call when auth is true.
func rewriteServer(t *testing.T) (*Server, func(auth bool, method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	cleanRewriteRules(t, m.pg)
	if m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(auth bool, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

type rewriteRuleJSON struct {
	ID       int64
	Name     string
	Enabled  bool
	Phase    string
	Priority int
	Matchers rewrite.Matchers
	Actions  []struct {
		Type, Name, Regex string
		Value             *string
		Sensitive         bool
		ValueSet          bool `json:"value_set"`
	}
	Note      string
	LoadError string `json:"load_error"`
}

func decodeRewriteRuleJSON(t *testing.T, resp *httptest.ResponseRecorder) rewriteRuleJSON {
	t.Helper()
	var r rewriteRuleJSON
	if resp.Code != 200 {
		t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func listRewriteRules(t *testing.T, request func(bool, string, string, string) *httptest.ResponseRecorder) (rules []rewriteRuleJSON, raw string) {
	t.Helper()
	resp := request(true, "GET", rewriteAPI, "")
	var out struct{ Rules []rewriteRuleJSON }
	if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &out) != nil || out.Rules == nil {
		t.Fatalf("list: HTTP %d %s", resp.Code, resp.Body.String())
	}
	return out.Rules, resp.Body.String()
}

// sentToTarget applies the request phase of the proxy's snapshot to a request:
// what the stored rules would do, read from the snapshot itself.
func sentToTarget(s *Server) rewrite.Request {
	u, _ := url.Parse("http://api.example/v1")
	return s.m.traffic.RewriteRules().Apply(rewrite.PhaseRequest, rewrite.Input{Request: rewrite.Request{Method: "GET", URL: u, Header: http.Header{}}}).Request
}
