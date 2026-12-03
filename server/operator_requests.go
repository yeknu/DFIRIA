package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Operator request HTTP handlers (DFIRIA): the task's board of accesses and
// context questions. Agents write it with request_access / ask_case_question;
// these routes serve the Requests tab, where the operator answers.

func (s *Server) listOperatorRequests(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	list, err := s.m.PG().OperatorRequests(id, r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.OperatorRequest{}
	}
	writeJSON(w, 200, list)
}

func operatorRequestID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, 400, "invalid request id")
		return 0, false
	}
	return rid, true
}

// operatorRequestHint is the hint a decision leaves for the planner. It carries
// the operator's own words and the request id only: the subject was written by
// an agent, and a hint of human origin is read as the operator's instruction.
func operatorRequestHint(req db.OperatorRequest) string {
	switch req.Status {
	case db.OperatorRequestAnswered:
		return fmt.Sprintf("Operator answered case question #%d (list_operator_requests shows the question): %s", req.ID, req.Answer)
	case db.OperatorRequestGranted:
		return fmt.Sprintf("Operator granted access request #%d (list_operator_requests shows which access): %s", req.ID, req.Answer)
	case db.OperatorRequestDenied:
		text := fmt.Sprintf("Operator denied access request #%d (list_operator_requests shows which access): plan without it.", req.ID)
		if req.Answer != "" {
			text += " Operator's note: " + req.Answer
		}
		return text
	}
	return ""
}

func (s *Server) resolveOperatorRequest(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	rid, ok := operatorRequestID(w, r)
	if !ok {
		return
	}
	var body struct {
		Status string `json:"status"`
		Answer string `json:"answer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req, err := s.m.PG().ResolveOperatorRequest(id, rid, body.Status, body.Answer)
	if err != nil {
		code := 400
		if errors.Is(err, db.ErrOperatorRequestNotFound) {
			code = 404
		}
		writeErr(w, code, err.Error())
		return
	}
	// The decision reaches the planner as a hint of the operator, which also wakes
	// it; a dismissal or a reopening only refreshes the task's views.
	if t := s.m.ResolveTask(r.PathValue("id")); t != nil {
		if text := strings.TrimSpace(operatorRequestHint(req)); text != "" && t.Store != nil {
			if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil); err == nil {
				t.NotifyHint("human", []string{text})
			} else {
				t.Notify()
			}
		} else {
			t.Notify()
		}
	}
	writeJSON(w, 200, req)
}

func (s *Server) deleteOperatorRequest(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	rid, ok := operatorRequestID(w, r)
	if !ok {
		return
	}
	if err := s.m.PG().DeleteOperatorRequest(id, rid); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	if t, ok := s.m.Task(r.PathValue("id")); ok {
		t.Notify()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
