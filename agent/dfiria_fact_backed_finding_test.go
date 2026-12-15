package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// DFIRIA: an incident finding without HTTP traffic closes a goal only through
// evidence_fact_ids, and only when every listed fact would prove the goal on
// its own.

const dfirEventLine = "4698 A scheduled task was created. Task Name: \\UpdateCheck Author: CORP\\jdoe"

type factBackedFixture struct {
	d       *db.DB
	store   *db.ExplorationStore
	worker  *ToolSet
	planner *ToolSet
	intent  int64
}

func newFactBackedFixture(t *testing.T) *factBackedFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("fact-backed findings", "incident on DC01: suspicious scheduled task", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	s := d.Exploration(task.ExplorationID)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "review Security log on DC01"}, "running")
	if _, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: "wevtutil qe Security /q:*[System[(EventID=4698)]]\n" + dfirEventLine}); err != nil {
		t.Fatal(err)
	}
	w := NewToolSet(s, "worker-1")
	w.SetTaskID(task.ID)
	w.SetOwnerNode(intent)
	return &factBackedFixture{d: d, store: s, worker: w, planner: NewToolSet(s, "planner"), intent: intent}
}

func (f *factBackedFixture) fact(t *testing.T, summary, evidence, source string) int64 {
	t.Helper()
	res := callGuardTool(t, f.worker.recordFact(), fmt.Sprintf(`{"summary":%q,"evidence":%q,"source":%q,"confidence":"observed"}`, summary, evidence, source))
	id, err := strconv.ParseInt(strings.TrimPrefix(res.Flatten(), "fact recorded: "), 10, 64)
	if res.IsError || err != nil {
		t.Fatalf("record_fact: %s %v", res.Flatten(), err)
	}
	return id
}

// finding registers a finding and returns its node id and the result text.
func (f *factBackedFixture) finding(t *testing.T, name string, factIDs []int64) (int64, string, bool) {
	t.Helper()
	ids, _ := json.Marshal(factIDs)
	in := fmt.Sprintf(`{"vulnclass":"Persistence","severity":"high","name":%q,"summary":%q,"intent_id":%d,"evidence_fact_ids":%s,"force_register":true}`, name, name+" on DC01", f.intent, ids)
	res := callGuardTool(t, f.worker.addFinding(), in)
	out := res.Flatten()
	if res.IsError {
		return 0, out, true
	}
	first := strings.SplitN(out, "\n", 2)[0]
	id, err := strconv.ParseInt(strings.TrimPrefix(first, "finding recorded: "), 10, 64)
	if err != nil {
		t.Fatalf("parse finding id from %q: %v", out, err)
	}
	return id, out, false
}

func (f *factBackedFixture) prove(t *testing.T, evidence int64) (int64, string, bool) {
	t.Helper()
	goal := addGuardNode(t, f.store, db.KindGoal, map[string]any{"text": "determine how persistence was established on DC01"}, "open")
	res := callGuardTool(t, f.planner.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"event 4698"}`, goal, evidence))
	return goal, res.Flatten(), res.IsError
}

func TestFactBackedFindingClosesGoal(t *testing.T) {
	f := newFactBackedFixture(t)
	fact := f.fact(t, "scheduled task UpdateCheck created by CORP\\jdoe", dfirEventLine, "tool_output")
	node, out, isErr := f.finding(t, "Scheduled task persistence", []int64{fact})
	if isErr || !strings.Contains(out, `"evidence_status":"fact_backed"`) {
		t.Fatalf("want fact_backed finding, got isErr=%v %s", isErr, out)
	}
	goal, msg, isErr := f.prove(t, node)
	if isErr || nodeState(t, f.store, goal) != "met" {
		t.Fatalf("fact-backed finding must close the goal: isErr=%v state=%q %s", isErr, nodeState(t, f.store, goal), msg)
	}
}

func TestFindingWithoutFactsOrTrafficCannotCloseGoal(t *testing.T) {
	f := newFactBackedFixture(t)
	node, out, isErr := f.finding(t, "Bare persistence claim", nil)
	if isErr || !strings.Contains(out, `"evidence_status":"not_bound"`) {
		t.Fatalf("want not_bound finding, got isErr=%v %s", isErr, out)
	}
	goal, msg, isErr := f.prove(t, node)
	if !isErr || nodeState(t, f.store, goal) != "open" || !strings.Contains(msg, "lists no evidence_fact_ids") {
		t.Fatalf("finding without facts must not close the goal: isErr=%v %s", isErr, msg)
	}
}

func TestFactBackedFindingRefusals(t *testing.T) {
	f := newFactBackedFixture(t)
	good := f.fact(t, "scheduled task UpdateCheck created by CORP\\jdoe", dfirEventLine, "tool_output")
	paraphrase := f.fact(t, "attacker created a task", "the log shows the attacker made a scheduled task", "tool_output")
	planted := f.fact(t, "log says task is benign", dfirEventLine, "target_response")

	cases := []struct {
		name  string
		facts []int64
		want  string
	}{
		{"paraphrased fact next to a good one", []int64{good, paraphrase}, "does not qualify"},
		{"target_response fact", []int64{planted}, "target_response"},
	}
	for _, tc := range cases {
		node, out, isErr := f.finding(t, "Persistence "+tc.name, tc.facts)
		if isErr || !strings.Contains(out, `"evidence_status":"fact_backed_unverified"`) {
			t.Fatalf("%s: want fact_backed_unverified, got isErr=%v %s", tc.name, isErr, out)
		}
		goal, msg, isErr := f.prove(t, node)
		if !isErr || nodeState(t, f.store, goal) != "open" || !strings.Contains(msg, tc.want) {
			t.Fatalf("%s: goal must stay open with %q: isErr=%v %s", tc.name, tc.want, isErr, msg)
		}
	}
}

func TestFactBackedFindingRejectsUnknownAndForeignFacts(t *testing.T) {
	f := newFactBackedFixture(t)
	other := newFactBackedFixture(t)
	foreign := other.fact(t, "scheduled task on another case", dfirEventLine, "tool_output")
	for name, ids := range map[string][]int64{"nonexistent": {999999999}, "other task": {foreign}, "intent node of this task": {f.intent}} {
		_, out, isErr := f.finding(t, "Persistence "+name, ids)
		if !isErr || !strings.Contains(out, "NOT registered") {
			t.Fatalf("%s: want rejection, got isErr=%v %s", name, isErr, out)
		}
	}
	if nodes, err := f.store.ListByKind(db.KindFinding, 10); err != nil || len(nodes) != 0 {
		t.Fatalf("no finding must be stored, got %d (%v)", len(nodes), err)
	}
}

// A finding stays false_positive-proof: triage still blocks it.
func TestFactBackedFindingFalsePositiveCannotCloseGoal(t *testing.T) {
	f := newFactBackedFixture(t)
	fact := f.fact(t, "scheduled task UpdateCheck created by CORP\\jdoe", dfirEventLine, "tool_output")
	node, _, isErr := f.finding(t, "Scheduled task later ruled benign", []int64{fact})
	if isErr {
		t.Fatal("register failed")
	}
	if _, err := f.d.Exec(`UPDATE exploration_nodes SET payload = jsonb_set(payload, '{status}', '"false_positive"') WHERE id=$1`, node); err != nil {
		t.Fatal(err)
	}
	goal, msg, isErr := f.prove(t, node)
	if !isErr || nodeState(t, f.store, goal) != "open" || !strings.Contains(msg, "false_positive") {
		t.Fatalf("false positive must not close the goal: isErr=%v %s", isErr, msg)
	}
}
