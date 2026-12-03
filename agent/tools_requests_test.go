package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// Without a task store the board tools answer with an error result instead of
// panicking, as the other domain tools do.
func TestOperatorRequestToolsGuardNilStore(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.WorkerTools() {
		switch tool.Name() {
		case "request_access", "ask_case_question", "list_operator_requests":
			res, err := tool.Call(context.Background(), json.RawMessage(`{"system":"DC01","access_type":"edr","reason":"r","question":"q","why":"w"}`), nil)
			if err != nil {
				t.Fatalf("%s: %v", tool.Name(), err)
			}
			if !res.IsError {
				t.Errorf("%s: no error result without a task store", tool.Name())
			}
		}
	}
	if ts.operatorRequestOverview() != nil {
		t.Error("overview without a task store is not nil")
	}
}

// The board tools reach the three agents that open and use the board, and the
// target gate reads no target from what they record.
func TestOperatorRequestToolsBindings(t *testing.T) {
	want := map[string][]string{
		"request_access":         {"goals", "planner", "worker"},
		"ask_case_question":      {"goals", "planner", "worker"},
		"list_operator_requests": {"planner", "worker"},
	}
	seen := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		agents, ok := want[seed.Key]
		if !ok {
			continue
		}
		seen[seed.Key] = true
		if got := strings.Join(seed.Agents, ","); got != strings.Join(agents, ",") {
			t.Errorf("%s bound to %q, want %q", seed.Key, got, strings.Join(agents, ","))
		}
		in := []byte(`{"system":"https://dc01.corp.example:5986","question":"Is 203.0.113.7 yours?","reason":"curl https://app.example.com"}`)
		if targets := intercept.ExtractTargets(seed.Key, in); len(targets) != 0 {
			t.Errorf("%s: the gate reads targets %+v", seed.Key, targets)
		}
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("%s is not in the tool catalog", k)
		}
	}
}

// The intake tail names only tools the goals agent is given with it.
func TestGoalsIntakeTailNamesItsTools(t *testing.T) {
	for _, name := range []string{"request_access", "ask_case_question"} {
		if !strings.Contains(goalsIntakeTail, name) {
			t.Errorf("the intake tail does not name %s", name)
		}
	}
}
