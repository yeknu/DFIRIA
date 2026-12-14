package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// artexDefaultPromptSHA256 is the SHA-256 of each built-in agent's default
// prompt in the ARTEX commit DFIRIA forked from (bf12c43). Built-in prompts are
// seeded only into an empty database, so a database created by ARTEX keeps the
// penetration-testing prompts after the switch to DFIRIA. upgradeUneditedPrompts
// replaces a prompt only when its active text is still byte-for-byte that ARTEX
// default: a prompt anyone edited (or one from another ARTEX version) is left
// alone, and the old version stays in the prompt history.
var artexDefaultPromptSHA256 = map[string]string{
	"auto":                   "0ebc29209d98a3d79d17d93ec613e52f2393dbff1b5d03abd158d99a0b9ea18b",
	"goals":                  "cf51a95afa3b88aefb3ccf842fab84bcc3f0e4016c275a1bd2fcc86a88e31ad4",
	"mainagent":              "df1221b3c91778b351945d9bc8ef36a8d46fcb3e1235ed74e75fafc8e8abbf17",
	"pentest":                "4d1468e0212389049ddeca46f2ed60516ad169888e4ed053d7f7e27e6bca6c2b",
	"planner":                "1bd1f553c7bc3a139aa608f13c52422e5201857326e0e7988d55cd521cf8f917",
	"reporter":               "02c7f98440e1815fdaa959c74046eafc6cbfe4421d6d556f9642e5468c79ed02",
	db.FindingRetestAgentKey: "12a8ea8c72ebf4d205f520c5b712df72629d439bfc0e94f1eb9ca679db222efd",
	"worker":                 "fb6d0e0419546a03a17a4f510eb89a768b272cec5c39e44a1e0f7f9f51cc85c5",
}

// dfiriaUpgradeNote is the prompt-history note of an upgraded prompt.
const dfiriaUpgradeNote = "DFIRIA default (replaced the unedited ARTEX default)"

// dfiriaDefaultPrompts returns the current code default of every built-in agent
// that has an entry in artexDefaultPromptSHA256.
func dfiriaDefaultPrompts() map[string]string {
	m := agent.BuiltinPromptSeeds()
	m["reporter"] = agent.ReporterDefaultPrompt
	m[db.FindingRetestAgentKey] = agent.RetesterDefaultPrompt
	return m
}

// upgradeUneditedPrompts swaps each unedited ARTEX default prompt for the DFIRIA
// default. Idempotent: once upgraded, the active text no longer matches the ARTEX
// hash. Best effort: a failure is logged and leaves that prompt as it was.
func upgradeUneditedPrompts(pg *db.DB) {
	for key, tmpl := range dfiriaDefaultPrompts() {
		want, ok := artexDefaultPromptSHA256[key]
		if !ok {
			continue
		}
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, err := pg.CurrentPrompt(a.ID)
		if err != nil || cur == "" {
			continue
		}
		sum := sha256.Sum256([]byte(cur))
		if hex.EncodeToString(sum[:]) != want {
			continue // edited, already upgraded, or from another ARTEX version
		}
		if _, err := pg.SavePrompt(a.ID, tmpl, dfiriaUpgradeNote, "system"); err != nil {
			log.Printf("[prompts] upgrade %s to the DFIRIA default failed: %v", key, err)
			continue
		}
		log.Printf("[prompts] %s: unedited ARTEX default replaced by the DFIRIA default (previous version kept in history)", key)
	}
}
