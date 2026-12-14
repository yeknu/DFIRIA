package agent

import "strings"
import "testing"

// The finding quality gates (attacker-goal proof standard, measured impact,
// proof basis, bounded testing) must stay in the executor agents' default
// seeds. Methodology adapted from VulnHunter (Apache-2.0) and
// bug-bounty-hunting-prompts (MIT).
func TestPromptSeedsCarryFindingQualityGates(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		// DFIRIA: the worker is an incident investigator (read-only bounds,
		// measured scope); the solo pentest seed keeps the original gates.
		var markers []string
		switch name {
		case "worker":
			markers = []string{
				"attacker's goal achieved end to end",
				"a number with its denominator",
				"State the proof basis",
				"read-only by default",
			}
		case "pentest":
			markers = []string{
				"attacker's goal achieved end to end",
				"a number with its denominator",
				"State the proof basis",
				"at most three non-owned objects",
			}
		}
		for _, marker := range markers {
			if !strings.Contains(tmpl, marker) {
				t.Errorf("%s seed missing quality-gate marker %q", name, marker)
			}
		}
	}
	for _, marker := range []string{
		"## Measured impact",
		"denominator",
		"claim, not a measurement",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing measured-impact marker %q", marker)
		}
	}
}
