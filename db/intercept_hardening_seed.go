package db

import (
	_ "embed"
	"fmt"
)

// dfiriaHardeningRulesSQL is the INSERT of hardening/intercept-rules.sql: operator
// approval before the agent acquires third-party code (downloads from code or
// exploit hosts, git clone, package installs, remote content piped to a shell)
// and a deny on reading the server keys or the DSN. Upstream ships these rules
// opt-in; DFIRIA seeds them by default. TestDFIRIAHardeningRulesMatchUpstreamFile
// keeps this copy identical to the block in hardening/intercept-rules.sql.
//
//go:embed dfiria_hardening_rules.sql
var dfiriaHardeningRulesSQL string

// settingDFIRIAHardeningRules marks the one-time seed as done.
const settingDFIRIAHardeningRules = "intercept_dfiria_hardening_rules_v1"

// seedDFIRIAHardeningRules inserts the [hardening] intercept rules once, on the
// first startup of a DFIRIA database. Gated by a settings flag, like the other
// intercept seeds, so an operator who later edits, disables or deletes a rule
// keeps that decision across restarts. A database where the rules were already
// applied by hand (hardening/apply-intercept-rules.sh) is left as it is.
func (d *DB) seedDFIRIAHardeningRules() error {
	if v, _, _ := d.GetSetting(settingDFIRIAHardeningRules); v == "done" {
		return nil
	}
	var existing int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name LIKE '[hardening]%'`).Scan(&existing); err != nil {
		return fmt.Errorf("count hardening rules: %w", err)
	}
	if existing == 0 {
		if _, err := d.Exec(dfiriaHardeningRulesSQL); err != nil {
			return fmt.Errorf("insert hardening rules: %w", err)
		}
	}
	return d.SetSetting(settingDFIRIAHardeningRules, "done")
}
