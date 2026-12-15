package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/m365"
)

// Microsoft 365 connector (DFIRIA): the app registration (Settings), the
// per-task authorization and the collections. The private key never leaves
// the server: the config route reports only whether one is stored.

func (s *Server) setupM365(ctx context.Context, dataDir string) {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	if n, err := pg.InterruptRunningM365Collections(); err != nil {
		slog.Warn("[m365] mark interrupted collections", "err", err)
	} else if n > 0 {
		slog.Info("[m365] collections interrupted by the restart", "count", n)
	}
	r := m365.NewRunner(ctx, pg, dataDir)
	r.MakeDir, r.Share = agent.EvidenceDirFuncs()
	r.Done = func(c db.M365Collection) {
		t, ok := s.m.Task(strconv.FormatInt(c.TaskID, 10))
		if !ok {
			return
		}
		text := fmt.Sprintf("Microsoft 365 collection #%d for %s finished with status %q. Read the result with m365_collection_status (id %d) before using its files.",
			c.ID, c.UPN, c.Status, c.ID)
		if t.Store != nil {
			if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "m365-connector", nil); err == nil {
				t.NotifyHint("m365-connector", []string{text})
				return
			}
		}
		t.Notify()
	}
	s.m365 = r
	agent.SetM365Runner(r)
}

func (s *Server) m365Ready(w http.ResponseWriter) bool {
	if s.m365 == nil {
		writeErr(w, 503, "the Microsoft 365 connector is not available")
		return false
	}
	return true
}

type m365ConfigView struct {
	TenantID    string                `json:"tenant_id"`
	ClientID    string                `json:"client_id"`
	Certificate *m365.CertificateInfo `json:"certificate,omitempty"`
	KeySet      bool                  `json:"private_key_set"`
	Configured  bool                  `json:"configured"`
}

func (s *Server) getM365Config(w http.ResponseWriter, _ *http.Request) {
	if !s.m365Ready(w) {
		return
	}
	cfg, err := s.m.PG().M365Credentials()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	v := m365ConfigView{TenantID: cfg.TenantID, ClientID: cfg.ClientID, KeySet: cfg.KeySet}
	if cfg.CertPEM != "" {
		if info, err := m365.DescribeCertificate(cfg.CertPEM); err == nil {
			v.Certificate = &info
		}
	}
	v.Configured = v.TenantID != "" && v.ClientID != "" && v.Certificate != nil && v.KeySet
	writeJSON(w, 200, v)
}

func (s *Server) putM365Config(w http.ResponseWriter, r *http.Request) {
	if !s.m365Ready(w) {
		return
	}
	var body struct {
		TenantID    string `json:"tenant_id"`
		ClientID    string `json:"client_id"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cur, err := s.m.PG().M365Credentials()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	key := body.PrivateKey
	if strings.TrimSpace(key) == "" {
		key = cur.KeyPEM // keep the stored key
	}
	cert := body.Certificate
	if strings.TrimSpace(cert) == "" {
		cert = cur.CertPEM // keep the stored certificate
	}
	// Validate the whole set before storing anything.
	if _, err := m365.ParseCredentials(m365.Credentials{
		TenantID: body.TenantID, ClientID: body.ClientID, CertPEM: cert, KeyPEM: key,
	}); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.PG().SaveM365Config(body.TenantID, body.ClientID, cert, body.PrivateKey); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.getM365Config(w, r)
}

func (s *Server) deleteM365Config(w http.ResponseWriter, _ *http.Request) {
	if !s.m365Ready(w) {
		return
	}
	if err := s.m.PG().DeleteM365Config(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) testM365Config(w http.ResponseWriter, r *http.Request) {
	if !s.m365Ready(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.m365.Test(ctx); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) getM365Authorization(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok || !s.m365Ready(w) {
		return
	}
	a, err := s.m.PG().M365AuthorizationFor(id)
	if errors.Is(err, db.ErrM365NotAuthorized) {
		writeJSON(w, 200, nil)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) putM365Authorization(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok || !s.m365Ready(w) {
		return
	}
	var body struct {
		Custodians   []string `json:"custodians"`
		From         string   `json:"from"`
		To           string   `json:"to"`
		AuthorizedBy string   `json:"authorized_by"`
		LegalBasis   string   `json:"legal_basis"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	from, err1 := parseM365Date(body.From, false)
	to, err2 := parseM365Date(body.To, true)
	if err := errors.Join(err1, err2); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a, err := s.m.PG().SetM365Authorization(db.M365Authorization{
		TaskID: id, Custodians: body.Custodians, From: from, To: to,
		AuthorizedBy: body.AuthorizedBy, LegalBasis: body.LegalBasis,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if t, ok := s.m.Task(r.PathValue("id")); ok {
		t.Notify()
	}
	writeJSON(w, 200, a)
}

func (s *Server) deleteM365Authorization(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok || !s.m365Ready(w) {
		return
	}
	if err := s.m.PG().DeleteM365Authorization(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listM365Collections(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok || !s.m365Ready(w) {
		return
	}
	list, err := s.m.PG().M365Collections(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.M365Collection{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) startM365Collection(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok || !s.m365Ready(w) {
		return
	}
	var body struct {
		UPN     string   `json:"upn"`
		From    string   `json:"from"`
		To      string   `json:"to"`
		Sources []string `json:"sources"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	from, err1 := parseM365Date(body.From, false)
	to, err2 := parseM365Date(body.To, true)
	if err := errors.Join(err1, err2); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c, err := s.m365.Start(id, m365.Request{UPN: body.UPN, From: from, To: to, Sources: body.Sources}, "operator")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

// parseM365Date accepts RFC 3339 or a date (UTC); a date at the end of a range
// means the end of that day.
func parseM365Date(s string, end bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date %q: use YYYY-MM-DD", s)
	}
	if end {
		return d.Add(24*time.Hour - time.Second), nil
	}
	return d, nil
}
