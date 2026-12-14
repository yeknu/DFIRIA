package server

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Every agent with an ARTEX hash has a DFIRIA default, and no DFIRIA default
// still hashes to the ARTEX one (otherwise the prompt was not rewritten and the
// upgrade would loop on it).
func TestDFIRIAPromptsDifferFromARTEXDefaults(t *testing.T) {
	defaults := dfiriaDefaultPrompts()
	for key, artex := range artexDefaultPromptSHA256 {
		tmpl, ok := defaults[key]
		if !ok {
			t.Errorf("%s: ARTEX hash listed but no DFIRIA default", key)
			continue
		}
		if sha256Hex(tmpl) == artex {
			t.Errorf("%s: the DFIRIA default is still the ARTEX default", key)
		}
	}
}

// An unedited ARTEX default is replaced by the DFIRIA default; an edited prompt
// is left alone; a second run changes nothing.
func TestUpgradeUneditedPrompts(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	seedPrompts(m.pg)

	planner, err := m.pg.GetAgentByKey("planner")
	if err != nil || planner == nil {
		t.Fatalf("planner agent: %v", err)
	}
	worker, err := m.pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent: %v", err)
	}
	origPlanner, _ := m.pg.CurrentPrompt(planner.ID)
	origWorker, _ := m.pg.CurrentPrompt(worker.ID)
	prevHashes := map[string]string{"planner": artexDefaultPromptSHA256["planner"], "worker": artexDefaultPromptSHA256["worker"]}
	t.Cleanup(func() {
		for k, v := range prevHashes {
			artexDefaultPromptSHA256[k] = v
		}
		_, _ = m.pg.SavePrompt(planner.ID, origPlanner, "test restore", "test")
		_, _ = m.pg.SavePrompt(worker.ID, origWorker, "test restore", "test")
	})

	// Stand-ins for the ARTEX texts (not kept in this repository): the planner
	// carries the "ARTEX default", the worker an operator edit of it.
	const fakeARTEX = "ARTEX planner default (test stand-in)"
	artexDefaultPromptSHA256["planner"] = sha256Hex(fakeARTEX)
	artexDefaultPromptSHA256["worker"] = sha256Hex("ARTEX worker default (test stand-in)")
	if _, err := m.pg.SavePrompt(planner.ID, fakeARTEX, "test", "test"); err != nil {
		t.Fatal(err)
	}
	const edited = "ARTEX worker default (test stand-in), edited by the operator"
	if _, err := m.pg.SavePrompt(worker.ID, edited, "test", "test"); err != nil {
		t.Fatal(err)
	}

	upgradeUneditedPrompts(m.pg)
	upgradeUneditedPrompts(m.pg) // idempotent

	defaults := dfiriaDefaultPrompts()
	if got, _ := m.pg.CurrentPrompt(planner.ID); got != defaults["planner"] {
		t.Fatalf("unedited ARTEX planner prompt not upgraded: %.80q", got)
	}
	if got, _ := m.pg.CurrentPrompt(worker.ID); got != edited {
		t.Fatalf("edited worker prompt was changed: %.80q", got)
	}
	versions, err := m.pg.ListPromptVersions(planner.ID)
	if err != nil {
		t.Fatal(err)
	}
	upgrades := 0
	for _, v := range versions {
		if v.Note == dfiriaUpgradeNote {
			upgrades++
		}
	}
	if upgrades != 1 {
		t.Fatalf("planner upgraded %d times, want exactly 1", upgrades)
	}
}
