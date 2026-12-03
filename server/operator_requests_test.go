package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Operator board (DFIRIA): agents record an access and a context question
// through their tools without pausing; the operator decides through the API, and
// each decision reaches the planner as a hint of human origin that carries the
// operator's words but not the agent-written subject.
func TestOperatorRequestsFlow(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)

	resp := request("POST", "/api/tasks", `{
		"description": "operator board flow test",
		"goal": "Establish how the lab host at http://127.0.0.1:9/v1 was accessed and record the outcome."
	}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("bad create response: %s", resp.Body.String())
	}
	id, err := json.Number(created.ID).Int64()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.m.pg.DeleteTask(id)
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = 'operator board flow test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = 'operator board flow test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})
	task := s.m.ResolveTask(created.ID)
	if task == nil || task.Store == nil {
		t.Fatal("task store not available")
	}

	// The agent path: the worker's own tools write the board.
	call := func(name, input string) map[string]any {
		t.Helper()
		for _, tool := range agent.NewToolSet(task.Store, "worker").WorkerTools() {
			if tool.Name() != name {
				continue
			}
			res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
			if err != nil || res.IsError {
				t.Fatalf("%s failed: %v %+v", name, err, res)
			}
			var out map[string]any
			if err := json.Unmarshal([]byte(operatorToolText(res)), &out); err != nil {
				t.Fatalf("%s returned no JSON: %+v", name, res)
			}
			return out
		}
		t.Fatalf("worker has no tool %s", name)
		return nil
	}
	const subject = "Was the lab host rebooted on purpose at 03:10 UTC on 2 March?"
	q := call("ask_case_question", `{"question":"`+subject+`","why":"rules out a crash","priority":"high"}`)
	if q["created"] != true || q["status"] != "open" {
		t.Fatalf("question not recorded: %+v", q)
	}
	if again := call("ask_case_question", `{"question":"`+strings.ToLower(subject)+`","why":"x"}`); again["created"] != false || again["id"] != q["id"] {
		t.Fatalf("the same question was recorded twice: %+v", again)
	}
	a := call("request_access", `{"system":"lab host","access_type":"linux_ssh","privilege":"read-only sudo for journalctl","reason":"read the auth log","priority":"blocking"}`)
	if a["created"] != true {
		t.Fatalf("access not recorded: %+v", a)
	}

	// The board through the API.
	resp = request("GET", fmt.Sprintf("/api/tasks/%s/operator-requests", created.ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("list failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var list []db.OperatorRequest
	if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatalf("want 2 requests, got %s", resp.Body.String())
	}
	if list[0].Kind != "question" || list[0].AskedBy != "worker" || list[1].Kind != "access" || list[1].AccessType != "linux_ssh" || !strings.Contains(list[1].Detail, "read-only sudo") {
		t.Fatalf("board content mismatch: %+v", list)
	}

	hints := func() []string {
		t.Helper()
		nodes, err := task.Store.ListAllByKind(db.KindHint, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range nodes {
			out = append(out, string(n.Payload))
		}
		return out
	}
	before := len(hints())

	// A wrong status for the kind is refused; an answer becomes an operator hint.
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/operator-requests/%d/resolve", created.ID, list[0].ID), `{"status":"granted","answer":"yes"}`)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("granting a question must be refused, got HTTP %d", resp.Code)
	}
	const answer = "Yes: planned patching window, change CHG-104."
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/operator-requests/%d/resolve", created.ID, list[0].ID), `{"status":"answered","answer":"`+answer+`"}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("answer failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	after := hints()
	if len(after) != before+1 {
		t.Fatalf("an answer must add one hint, had %d now %d", before, len(after))
	}
	hint := after[len(after)-1]
	for _, h := range after {
		if strings.Contains(h, answer) {
			hint = h
		}
	}
	if !strings.Contains(hint, answer) || strings.Contains(hint, "rebooted on purpose") {
		t.Fatalf("the hint must carry the operator's answer and not the agent-written subject: %s", hint)
	}

	// The agent reads the answer back, and asking again returns it.
	back := call("ask_case_question", `{"question":"`+subject+`","why":"x"}`)
	if back["created"] != false || back["answer"] != answer {
		t.Fatalf("answered question not returned to the agent: %+v", back)
	}
	listed := call("list_operator_requests", `{"status":"answered"}`)
	if reqs, _ := listed["requests"].([]any); len(reqs) != 1 {
		t.Fatalf("list_operator_requests(answered): %+v", listed)
	}

	// Denying needs no note; dismissing leaves no hint.
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/operator-requests/%d/resolve", created.ID, list[1].ID), `{"status":"denied","answer":""}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("deny failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	n := len(hints())
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/operator-requests/%d/resolve", created.ID, list[1].ID), `{"status":"dismissed"}`)
	if resp.Code != http.StatusOK || len(hints()) != n {
		t.Fatalf("dismiss: HTTP %d, hints %d → %d", resp.Code, n, len(hints()))
	}

	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/operator-requests/999999", created.ID), "")
	if resp.Code != http.StatusNotFound {
		t.Fatalf("deleting an unknown request must 404, got HTTP %d", resp.Code)
	}
	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/operator-requests/%d", created.ID, list[1].ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("delete failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
}

// operatorToolText joins the text blocks of a tool result.
func operatorToolText(res actool.Result) string {
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}
