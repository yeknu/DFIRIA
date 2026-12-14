package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded copy must stay the exact INSERT block of the upstream opt-in file,
// so hardening/rulecheck (which tests that file's regexes) also covers what DFIRIA
// seeds.
func TestDFIRIAHardeningRulesMatchUpstreamFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "hardening", "intercept-rules.sql"))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(dfiriaHardeningRulesSQL)
	if want == "" || !strings.Contains(string(raw), want) {
		t.Fatal("db/dfiria_hardening_rules.sql differs from the INSERT block of hardening/intercept-rules.sql; copy it again")
	}
}

// A DFIRIA database starts with the [hardening] rules enabled, and the one-time
// seed does not resurrect a rule the operator deleted.
func TestDFIRIAHardeningRulesSeeded(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	type rule struct {
		action  string
		enabled bool
	}
	read := func() map[string]rule {
		t.Helper()
		rows, err := d.Query(`SELECT name, action, enabled FROM intercept_rules WHERE name LIKE '[hardening]%'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]rule{}
		for rows.Next() {
			var name string
			var r rule
			if err := rows.Scan(&name, &r.action, &r.enabled); err != nil {
				t.Fatal(err)
			}
			out[name] = r
		}
		return out
	}

	got := read()
	for name, want := range map[string]rule{
		"[hardening] Third-party code download from code/exploit hosts": {"ask", true},
		"[hardening] git clone":                       {"ask", true},
		"[hardening] Package installation":            {"ask", true},
		"[hardening] Remote content piped to a shell": {"ask", true},
		"[hardening] Access to server keys or DSN":    {"deny", true},
	} {
		if r, ok := got[name]; !ok || r != want {
			t.Errorf("%s = %+v (present %v), want %+v", name, r, ok, want)
		}
	}

	// Deleting a rule and re-running the seed (done flag set) keeps it deleted.
	const victim = "[hardening] git clone"
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, victim); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Restore the full set for other tests sharing this database.
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name LIKE '[hardening]%'`)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingDFIRIAHardeningRules)
		_ = d.seedDFIRIAHardeningRules()
	})
	if err := d.seedDFIRIAHardeningRules(); err != nil {
		t.Fatal(err)
	}
	if _, ok := read()[victim]; ok {
		t.Fatalf("%s came back after the seed ran again", victim)
	}
}
