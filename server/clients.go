package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/access"
	"github.com/Autumn-27/artex/db"
)

// Clients and accesses (DFIRIA). A client groups the accesses to its
// infrastructure; a task assigned to a client can be granted some of them.
// Secret fields are accepted on create/update and never returned.

func clientPathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid "+name)
		return 0, false
	}
	return id, true
}

func (s *Server) listClients(w http.ResponseWriter, _ *http.Request) {
	list, err := s.m.PG().Clients()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

type clientBody struct {
	Name                 string   `json:"name"`
	Domains              []string `json:"domains"`
	AllowedLLMProfileIDs []int64  `json:"allowed_llm_profile_ids"`
	Notes                string   `json:"notes"`
}

func (b clientBody) input() db.ClientInput {
	return db.ClientInput{Name: b.Name, Domains: b.Domains, AllowedLLMProfileIDs: b.AllowedLLMProfileIDs, Notes: b.Notes}
}

func (s *Server) createClient(w http.ResponseWriter, r *http.Request) {
	var b clientBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	c, err := s.m.PG().CreateClient(b.input())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) updateClient(w http.ResponseWriter, r *http.Request) {
	id, ok := clientPathID(w, r, "cid")
	if !ok {
		return
	}
	var b clientBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	c, err := s.m.PG().UpdateClient(id, b.input())
	if errors.Is(err, db.ErrClientNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) listAccessTemplates(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, access.All())
}

func (s *Server) listAccesses(w http.ResponseWriter, r *http.Request) {
	var cid int64
	if v := r.URL.Query().Get("client_id"); v != "" {
		cid, _ = strconv.ParseInt(v, 10, 64)
	}
	list, err := s.m.PG().Accesses(cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

type accessBody struct {
	ClientID    int64             `json:"client_id"`
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Values      map[string]string `json:"values"`
	Enabled     *bool             `json:"enabled"`
}

func (s *Server) createAccess(w http.ResponseWriter, r *http.Request) {
	var b accessBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	tpl, ok := access.Get(b.Type)
	if !ok {
		writeErr(w, 400, "unknown access type")
		return
	}
	if _, err := s.m.PG().ClientByID(b.ClientID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg, secret := tpl.Split(b.Values)
	if err := tpl.Validate(cfg, secret); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enabled := b.Enabled == nil || *b.Enabled
	a, err := s.m.PG().CreateAccess(db.AccessInput{ClientID: b.ClientID, Type: b.Type, Name: b.Name, Description: b.Description,
		Config: cfg, Secret: secret, Enabled: enabled})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) updateAccess(w http.ResponseWriter, r *http.Request) {
	id, ok := clientPathID(w, r, "aid")
	if !ok {
		return
	}
	var b accessBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cur, stored, err := s.m.PG().AccessWithSecret(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	tpl, ok := access.Get(cur.Type)
	if !ok {
		writeErr(w, 400, "unknown access type")
		return
	}
	cfg, secret := tpl.Split(b.Values)
	// Empty secret fields keep the stored value; validate the effective set.
	effective := map[string]string{}
	for k, v := range stored {
		effective[k] = v
	}
	for k, v := range secret {
		if v != "" {
			effective[k] = v
		}
	}
	if err := tpl.Validate(cfg, effective); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enabled := cur.Enabled
	if b.Enabled != nil {
		enabled = *b.Enabled
	}
	a, err := s.m.PG().UpdateAccess(id, db.AccessInput{Name: b.Name, Description: b.Description, Config: cfg, Secret: secret, Enabled: enabled})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) deleteAccess(w http.ResponseWriter, r *http.Request) {
	id, ok := clientPathID(w, r, "aid")
	if !ok {
		return
	}
	if err := s.m.PG().DeleteAccess(id); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) testAccess(w http.ResponseWriter, r *http.Request) {
	id, ok := clientPathID(w, r, "aid")
	if !ok {
		return
	}
	a, secret, err := s.m.PG().AccessWithSecret(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	tpl, ok := access.Get(a.Type)
	if !ok {
		writeErr(w, 400, "unknown access type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	terr := tpl.Test(ctx, a.Config, secret)
	_ = s.m.PG().RecordAccessTest(id, terr)
	s.m.PG().RecordAccessUse(id, a.ClientID, 0, "operator", "test", terr == nil, errText(terr))
	if terr != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": terr.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) accessUsage(w http.ResponseWriter, r *http.Request) {
	id, ok := clientPathID(w, r, "aid")
	if !ok {
		return
	}
	list, err := s.m.PG().AccessUsageLog(id, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

// taskClientView is the client of a task, the accesses granted to it and the
// other accesses of that client that could be granted.
type taskClientView struct {
	Client    *db.Client  `json:"client"`
	Granted   []db.Access `json:"granted"`
	Available []db.Access `json:"available"`
}

func (s *Server) getTaskClient(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	v := taskClientView{Granted: []db.Access{}, Available: []db.Access{}}
	client, err := s.m.PG().TaskClient(id)
	if errors.Is(err, db.ErrTaskHasNoClient) {
		writeJSON(w, 200, v)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	v.Client = &client
	if v.Granted, err = s.m.PG().TaskAccesses(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	all, err := s.m.PG().Accesses(client.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	granted := map[int64]bool{}
	for _, g := range v.Granted {
		granted[g.ID] = true
	}
	for _, a := range all {
		if !granted[a.ID] {
			v.Available = append(v.Available, a)
		}
	}
	writeJSON(w, 200, v)
}

func (s *Server) setTaskClientHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	var b struct {
		ClientID *int64 `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if b.ClientID != nil {
		c, err := s.m.PG().ClientByID(*b.ClientID)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if t, ok := s.m.Task(r.PathValue("id")); ok {
			if err := s.checkClientModelsForTask(t, &c); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	if err := s.m.PG().SetTaskClient(id, b.ClientID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.getTaskClient(w, r)
}

func (s *Server) grantTaskAccessHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	var b struct {
		AccessID int64 `json:"access_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.m.PG().GrantTaskAccess(id, b.AccessID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if a, err := s.m.PG().AccessByID(b.AccessID); err == nil {
		s.m.PG().RecordAccessUse(a.ID, a.ClientID, id, "operator", "grant", true, "")
	}
	if t, ok := s.m.Task(r.PathValue("id")); ok {
		t.Notify()
	}
	s.getTaskClient(w, r)
}

func (s *Server) revokeTaskAccessHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	aid, ok := clientPathID(w, r, "aid")
	if !ok {
		return
	}
	if err := s.m.PG().RevokeTaskAccess(id, aid); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if a, err := s.m.PG().AccessByID(aid); err == nil {
		s.m.PG().RecordAccessUse(a.ID, a.ClientID, id, "operator", "revoke", true, "")
	}
	s.getTaskClient(w, r)
}

// checkClientModelsForTask enforces the client's approved models: every model
// the task would use (agent bindings, its own chain or the global one) must be
// an LLM profile approved for the client's data. client nil = the task's own.
func (s *Server) checkClientModelsForTask(t *Task, client *db.Client) error {
	if t == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	if client == nil {
		taskID, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil {
			return nil
		}
		c, err := s.m.pg.TaskClient(taskID)
		if errors.Is(err, db.ErrTaskHasNoClient) {
			return nil
		}
		if err != nil {
			return err
		}
		client = &c
	}
	var ids []int64
	for _, role := range []string{"mainagent", "planner", "worker"} {
		res, err := s.resolveTaskRoleLLM(t, role)
		if err != nil {
			return err
		}
		if res.ProfileID == nil {
			if res.Available {
				return fmt.Errorf("%w: the %s would use the %s configuration, not an approved LLM profile", db.ErrModelNotApproved, role, res.Source)
			}
			continue // no model at all: the start fails on its own
		}
		ids = append(ids, *res.ProfileID)
	}
	if len(ids) == 0 {
		return nil // no model resolves: nothing can run, and the start reports it
	}
	return client.CheckClientModels(ids)
}

// checkClientModelsForProfiles checks an explicit profile chain against the
// client of a task about to be created.
func (s *Server) checkClientModelsForProfiles(clientID int64, profileIDs []int64) error {
	c, err := s.m.PG().ClientByID(clientID)
	if err != nil {
		return err
	}
	if len(profileIDs) == 0 {
		return fmt.Errorf("a task of client %s must name its LLM profiles, chosen among the ones approved for this client", c.Name)
	}
	return c.CheckClientModels(profileIDs)
}
