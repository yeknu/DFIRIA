package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// DFIRIA: a finding without proof traffic reaches "verified" only when every
// evidence fact is verified and every quote appears in the recorded activity
// behind those facts.

const dfirLogLine = "4698 A scheduled task was created. Task Name: \\Microsoft\\Windows\\UpdateCheck Author: CORP\\jdoe"

// addEvidenceFact writes a fact node into the finding's exploration and links
// it to the finding through evidence_fact_ids. activityKind "" means no
// activity at all; otherwise an activity row is written and referenced.
func addEvidenceFact(t *testing.T, s *Server, findingNodeID int64, payload map[string]any, activityKind, worker, detail string) int64 {
	t.Helper()
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM exploration_nodes WHERE id=$1`, findingNodeID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	es := s.m.pg.Exploration(expID)
	if activityKind != "" {
		actID, err := es.AppendActivity(db.Activity{Worker: worker, Kind: activityKind, Tool: "Bash", Detail: detail})
		if err != nil {
			t.Fatal(err)
		}
		payload["provenance_activity_id"] = actID
	}
	factID, err := es.AddNode(db.KindFact, payload, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(payload, '{evidence_fact_ids}', COALESCE(payload->'evidence_fact_ids','[]'::jsonb) || to_jsonb($2::bigint))
WHERE id=$1`, findingNodeID, factID); err != nil {
		t.Fatal(err)
	}
	return factID
}

func verifiedFactPayload() map[string]any {
	return map[string]any{"summary": "scheduled task created by jdoe", "source": "tool_output", "provenance": "recorded_activity", "confidence": "observed", "evidence": dfirLogLine}
}

func quoteArg(q string) string {
	raw, _ := json.Marshal([]string{q})
	return fmt.Sprintf(`,"poe_level":3,"evidence_quotes":%s`, raw)
}

func TestDFIRIAVerificationFromVerifiedFact(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	addEvidenceFact(t, s, f.NodeID, verifiedFactPayload(), "tool_result", "worker-1", "wevtutil qe Security\n"+dfirLogLine)
	msg, isErr := updateReport(t, s, f.NodeID, quoteArg(dfirLogLine))
	if isErr {
		t.Fatalf("report failed: %s", msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified {
		t.Fatalf("want verified, got %s (%s)", status, note)
	}
}

func TestDFIRIAVerificationFromFactsRefusals(t *testing.T) {
	cases := []struct {
		name         string
		payload      func() map[string]any
		activityKind string
		worker       string
		quote        string
		poe          string
		wantNote     string
	}{
		{"invented quote", verifiedFactPayload, "tool_result", "worker-1", "Task Name: \\Evil\\Backdoor created by SYSTEM", "", "quote not found"},
		{"poe below L3", verifiedFactPayload, "tool_result", "worker-1", dfirLogLine, `,"poe_level":2,"evidence_quotes":["` + strings.ReplaceAll(dfirLogLine, `\`, `\\`) + `"]`, "below L3"},
		{"inferred fact", func() map[string]any { p := verifiedFactPayload(); p["confidence"] = "inferred"; return p }, "tool_result", "worker-1", dfirLogLine, "", "is not observed"},
		{"unverified provenance", func() map[string]any { p := verifiedFactPayload(); p["provenance"] = "unverified"; return p }, "tool_result", "worker-1", dfirLogLine, "", "cannot back a verified finding"},
		{"target_response source", func() map[string]any { p := verifiedFactPayload(); p["source"] = "target_response"; return p }, "tool_result", "worker-1", dfirLogLine, "", "cannot back a verified finding"},
		{"capability entry", func() map[string]any { p := verifiedFactPayload(); p["subtype"] = db.FactSubtypeCapability; return p }, "tool_result", "worker-1", dfirLogLine, "", "capability entry"},
		{"no activity", verifiedFactPayload, "", "", dfirLogLine, "", "not tied to a recorded activity"},
		{"activity is assistant text", verifiedFactPayload, "text", "worker-1", dfirLogLine, "", "not backed by a matching recorded activity"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, f, _ := verificationFixture(t, "")
			addEvidenceFact(t, s, f.NodeID, tc.payload(), tc.activityKind, tc.worker, "wevtutil qe Security\n"+dfirLogLine)
			extra := tc.poe
			if extra == "" {
				extra = quoteArg(tc.quote)
			}
			if msg, isErr := updateReport(t, s, f.NodeID, extra); isErr {
				t.Fatalf("report failed: %s", msg)
			}
			status, _, note, _ := storedVerification(t, s, f.FindingID)
			if status != db.VerificationUnverified || !strings.Contains(note, tc.wantNote) {
				t.Fatalf("want unverified with %q, got %s (%s)", tc.wantNote, status, note)
			}
		})
	}
}

// One weak fact disqualifies the set, even next to a verified one.
func TestDFIRIAVerificationOneWeakFactBlocks(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	addEvidenceFact(t, s, f.NodeID, verifiedFactPayload(), "tool_result", "worker-1", dfirLogLine)
	weak := verifiedFactPayload()
	weak["provenance"] = "unverified"
	addEvidenceFact(t, s, f.NodeID, weak, "", "", "")
	if msg, isErr := updateReport(t, s, f.NodeID, quoteArg(dfirLogLine)); isErr {
		t.Fatalf("report failed: %s", msg)
	}
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationUnverified {
		t.Fatalf("want unverified, got %s (%s)", status, note)
	}
}

// A fact of another task cannot back this finding.
func TestDFIRIAVerificationForeignFactRefused(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	other, err := s.m.CreateTask("other incident", "another case", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var otherExp, otherID int64
	if err := s.m.pg.QueryRow(`SELECT id, exploration_id FROM tasks WHERE id=$1::bigint`, other.ID).Scan(&otherID, &otherExp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(otherID) })
	es := s.m.pg.Exploration(otherExp)
	actID, err := es.AppendActivity(db.Activity{Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: dfirLogLine})
	if err != nil {
		t.Fatal(err)
	}
	p := verifiedFactPayload()
	p["provenance_activity_id"] = actID
	foreign, err := es.AddNode(db.KindFact, p, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET payload = jsonb_set(payload, '{evidence_fact_ids}', to_jsonb(ARRAY[$2::bigint])) WHERE id=$1`, f.NodeID, foreign); err != nil {
		t.Fatal(err)
	}
	if msg, isErr := updateReport(t, s, f.NodeID, quoteArg(dfirLogLine)); isErr {
		t.Fatalf("report failed: %s", msg)
	}
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationUnverified || !strings.Contains(note, "not a fact of this finding's task") {
		t.Fatalf("want unverified foreign fact, got %s (%s)", status, note)
	}
}
