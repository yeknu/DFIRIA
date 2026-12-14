package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

func TestNoiseProfileSettingHTTP(t *testing.T) {
	skipWithoutDSN(t)
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	t.Setenv("ARTEX_NOISE_PROFILE", "quiet")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "artex-noise-test/1")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	clear := func() {
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingNoiseProfile); err != nil {
			t.Error(err)
		}
	}
	clear()
	defer clear() // before m.Close

	// DFIRIA: the profile is always off (a strict passthrough, as upstream: no
	// pacing and no ARTEX_TARGET_USER_AGENT), whatever the env or the stored
	// setting say.
	if p := startupNoiseProfile(m.pg); p.Name != "off" {
		t.Fatalf("env quiet, no setting: %q, want off", p.Name)
	}
	if err := m.pg.SetSetting(settingNoiseProfile, "balanced"); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	m2.Close()
	if p := egress.CurrentProfile(); p.Name != "off" || p.RPS != 0 || p.UserAgent != "" {
		t.Fatalf("NewManager with setting balanced applied %+v, want the off passthrough", p)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := do(http.MethodGet, "/api/settings", ""); code != 200 || out["noise_profile"] != "off" {
		t.Fatalf("GET settings: %d noise_profile=%v", code, out["noise_profile"])
	}
	for _, bad := range []string{`{"noise_profile":"Aggressive"}`, `{"noise_profile":"quiet"}`, `{"noise_profile":"balanced"}`, `{"noise_profile":"loud"}`, `{"noise_profile":""}`, `{"noise_profile":1}`} {
		if code, _ := do(http.MethodPut, "/api/settings", bad); code != 400 {
			t.Errorf("PUT %s: %d, want 400", bad, code)
		}
	}
	if egress.CurrentProfile().Name != "off" {
		t.Fatalf("after rejected PUTs: current %q, want off", egress.CurrentProfile().Name)
	}
	if code, out := do(http.MethodPut, "/api/settings", `{"noise_profile":"off"}`); code != 200 || out["noise_profile"] != "off" {
		t.Fatalf("PUT off: %d noise_profile=%v", code, out["noise_profile"])
	}

	// The noise endpoint still answers; with the off passthrough there is no
	// pacing, so no per-host counters.
	code, out := do(http.MethodGet, "/api/settings/noise", "")
	if hosts, _ := out["hosts"].([]any); code != 200 || out["profile"] != "off" || len(hosts) != 0 {
		t.Fatalf("GET noise: %d %v", code, out)
	}
}
