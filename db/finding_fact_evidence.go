package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// DFIRIA: most incident findings rest on host evidence (log entries, registry
// keys, files, EDR alerts), not on captured HTTP traffic. A finding can name
// the facts it rests on (payload.evidence_fact_ids). This file reads the
// recorded activity behind those facts so the reporter's quotes can be checked
// against what a tool or the operator actually produced, the same way quotes
// are checked against bound traffic bodies.

// FindingFactEvidence is the recorded text behind a finding's evidence facts.
type FindingFactEvidence struct {
	FactIDs []int64
	// Texts holds one entry per fact: the summary and detail of the recorded
	// activity (tool_result row or operator message) the fact is tied to.
	Texts []string
}

// FindingFactEvidenceForNode loads the evidence facts of the finding node and
// the recorded activity behind each one. It returns reason != "" (and no
// texts) when the finding lists no facts or when any fact would not prove a
// goal on its own: not observed, unverified provenance, source/provenance
// mismatch, target_response, a capability entry, or no matching activity in
// the finding's own exploration. One weak fact disqualifies the whole set.
func (d *DB) FindingFactEvidenceForNode(ctx context.Context, findingNodeID int64) (out FindingFactEvidence, reason string, err error) {
	var expID int64
	var rawPayload []byte
	err = d.QueryRowContext(ctx, `SELECT exploration_id, payload FROM exploration_nodes WHERE id=$1 AND kind='finding'`, findingNodeID).Scan(&expID, &rawPayload)
	if err == sql.ErrNoRows {
		return out, "finding node not found", nil
	}
	if err != nil {
		return out, "", err
	}
	var fp struct {
		IDs []int64 `json:"evidence_fact_ids"`
	}
	_ = json.Unmarshal(rawPayload, &fp)
	if len(fp.IDs) == 0 {
		return out, "no evidence facts listed", nil
	}
	for _, factID := range fp.IDs {
		var raw []byte
		err = d.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact'`, factID, expID).Scan(&raw)
		if err == sql.ErrNoRows {
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d is not a fact of this finding's task", factID), nil
		}
		if err != nil {
			return FindingFactEvidence{}, "", err
		}
		var p struct {
			Subtype    string `json:"subtype"`
			Source     string `json:"source"`
			Provenance string `json:"provenance"`
			Confidence string `json:"confidence"`
			ActivityID int64  `json:"provenance_activity_id"`
		}
		_ = json.Unmarshal(raw, &p)
		norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
		if p.Subtype == FactSubtypeCapability {
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d is a capability entry, not an observed fact", factID), nil
		}
		if norm(p.Confidence) != "observed" {
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d is not observed", factID), nil
		}
		var activityCond string
		switch {
		case norm(p.Source) == "tool_output" && norm(p.Provenance) == "recorded_activity":
			activityCond = `kind='tool_result'`
		case norm(p.Source) == "operator_input" && norm(p.Provenance) == "operator_input":
			activityCond = `worker='user' AND kind='user'`
		default:
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d has source %q with provenance %q, which cannot back a verified finding", factID, p.Source, p.Provenance), nil
		}
		if p.ActivityID <= 0 {
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d is not tied to a recorded activity", factID), nil
		}
		var summary, detail string
		err = d.QueryRowContext(ctx, `SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity WHERE id=$1 AND exploration_id=$2 AND `+activityCond, p.ActivityID, expID).Scan(&summary, &detail)
		if err == sql.ErrNoRows {
			return FindingFactEvidence{}, fmt.Sprintf("evidence fact %d is not backed by a matching recorded activity in this task", factID), nil
		}
		if err != nil {
			return FindingFactEvidence{}, "", err
		}
		out.FactIDs = append(out.FactIDs, factID)
		out.Texts = append(out.Texts, summary+"\n"+detail)
	}
	return out, "", nil
}
