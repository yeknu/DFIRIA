package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// Every traffic-manipulation endpoint is removed in DFIRIA: an authenticated
// call gets 410 Gone with the removal message, never the old handler.
func TestTrafficManipulationEndpointsGone(t *testing.T) {
	_, request := rewriteServer(t)
	routes := []struct{ method, path, body string }{
		{http.MethodPost, "/api/traffic/replay", `{"exchange_id":1}`},
		{http.MethodGet, "/api/traffic/rewrite-rules", ""},
		{http.MethodPost, "/api/traffic/rewrite-rules", `{"name":"x"}`},
		{http.MethodPut, "/api/traffic/rewrite-rules/1", `{"name":"x"}`},
		{http.MethodDelete, "/api/traffic/rewrite-rules/1", ""},
		{http.MethodPost, "/api/traffic/rewrite-rules/1/toggle", `{"enabled":true}`},
		{http.MethodGet, "/api/traffic/hooks", ""},
		{http.MethodPost, "/api/traffic/hooks", `{"name":"x"}`},
		{http.MethodPut, "/api/traffic/hooks/1", `{"name":"x"}`},
		{http.MethodDelete, "/api/traffic/hooks/1", ""},
		{http.MethodPost, "/api/traffic/hooks/1/toggle", `{"enabled":true}`},
		{http.MethodGet, "/api/traffic/hooks/1/versions", ""},
		{http.MethodPost, "/api/traffic/hooks/1/rollback", `{"version":1}`},
		{http.MethodPost, "/api/traffic/hooks/dry-run", `{}`},
	}
	for _, rt := range routes {
		w := request(true, rt.method, rt.path, rt.body)
		if w.Code != http.StatusGone {
			t.Errorf("%s %s = %d, want 410", rt.method, rt.path, w.Code)
			continue
		}
		if !strings.Contains(w.Body.String(), "not available in DFIRIA") {
			t.Errorf("%s %s body = %q, want the DFIRIA removal message", rt.method, rt.path, w.Body.String())
		}
	}
}

// The capture proxy never loads tamper hooks or rewrite rules, even with the
// upstream kill switch turned on.
func TestTrafficManipulationNeverLoaded(t *testing.T) {
	s, _ := rewriteServer(t)
	t.Setenv("ARTEX_TAMPER_HOOKS_ENABLED", "1")
	s.m.reloadTamperHooks()
	if hs := s.m.hookSet.Load(); hs != nil {
		t.Fatalf("tamper hooks loaded with ARTEX_TAMPER_HOOKS_ENABLED=1: %+v", hs)
	}
	s.m.reloadRewriteRules()
	set := s.m.rewriteSet.Load()
	if set == nil {
		t.Fatal("rewrite set not published")
	}
	if n := set.Len(rewrite.PhaseRequest) + set.Len(rewrite.PhaseResponse); n != 0 {
		t.Fatalf("rewrite rules loaded: %d, want 0", n)
	}
}
