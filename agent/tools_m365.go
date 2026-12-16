package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/m365"
	actool "github.com/Autumn-27/norma/tool"
)

// Microsoft 365 collection tools (DFIRIA). The server holds the app
// registration and runs the collection; the agent only names the custodian, the
// range and the sources, inside the authorization the operator recorded for the
// task. The records land read-only in the task's evidence folder.

var m365Runner *m365.Runner

// SetM365Runner wires the server's collection runner. Nil: the tools report the
// connector unavailable.
func SetM365Runner(r *m365.Runner) { m365Runner = r }

func m365CollectionView(c db.M365Collection) map[string]any {
	out := map[string]any{
		"id": c.ID, "upn": c.UPN, "from": c.From, "to": c.To, "sources": c.Sources,
		"status": c.Status, "started_at": c.StartedAt,
	}
	if c.Dir != "" {
		out["path"] = m365.RelativeToRunDir(c.Dir)
	}
	if c.Progress != "" {
		out["progress"] = c.Progress
	}
	if c.FinishedAt != nil {
		out["finished_at"] = *c.FinishedAt
	}
	if c.Error != "" {
		out["error"] = c.Error
	}
	if len(c.Manifest) > 0 {
		var m struct {
			Sources []struct {
				Source  string `json:"source"`
				Status  string `json:"status"`
				Records int    `json:"records"`
				File    string `json:"file"`
				Note    string `json:"note"`
				Error   string `json:"error"`
			} `json:"sources"`
		}
		if json.Unmarshal(c.Manifest, &m) == nil {
			out["sources_result"] = m.Sources
		}
	}
	return out
}

func (t *ToolSet) m365Collect() actool.CoreTool {
	return writeTool(
		"m365_collect",
		"Collect a custodian's Microsoft 365 activity logs (read-only) through the connector the operator configured: Purview audit records (SharePoint/OneDrive downloads, sync and sharing links; Exchange Send, MailItemsAccessed, inbox-rule and forwarding changes; Entra logons), Entra sign-ins (interactive and non-interactive), Entra directory audits, current Inbox rules, message trace of the mail the custodian sent (metadata only, no body) and the Defender/Purview alerts that mention the custodian. No mail or file content is ever collected. "+
			"Uses a Microsoft 365 access granted to this task (see list_accesses; access_id can be omitted when only one is granted). Only works for the custodian accounts and the date range the operator authorized on the task's Accesses tab, and only for accounts in the client's own domains; anything outside is refused. If no access or authorization is recorded, use request_access (access_type identity/mail audit) to ask for it and keep working. "+
			"The collection runs in the background (the audit query can take from minutes to hours): poll m365_collection_status, then read the JSON-lines files at the returned path with jq/python (one record per line; manifest.json describes each source; SHA256SUMS lets you check integrity). Entra sign-ins only go back 30 days: collect them first.\n"+
			"Returns: {id, status, path, sources, next}.",
		obj(map[string]any{
			"access_id": map[string]any{"type": "integer", "description": "id of the Microsoft 365 access to use, from list_accesses (optional when the task has exactly one)"},
			"upn":       str("the custodian's user principal name, e.g. name@contoso.com (must be authorized for this task)"),
			"from":      str("start of the range, RFC 3339 or YYYY-MM-DD (UTC)"),
			"to":        str("end of the range, RFC 3339 or YYYY-MM-DD (UTC); a date means the end of that day"),
			"sources":   map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": m365.AllSources}, "description": "sources to collect; empty = all"},
		}, "upn", "from", "to"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if m365Runner == nil {
				return actool.Errorf("m365_collect is not available: the Microsoft 365 connector is not enabled on this server"), nil
			}
			taskID, why := t.operatorRequestTaskID()
			if taskID <= 0 {
				return actool.Errorf("m365_collect " + why), nil
			}
			var a struct {
				AccessID int64    `json:"access_id"`
				UPN      string   `json:"upn"`
				From     string   `json:"from"`
				To       string   `json:"to"`
				Sources  []string `json:"sources"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.AccessID <= 0 {
				granted, err := m365Runner.DB.TaskAccesses(taskID)
				if err != nil {
					return actool.Errorf("list accesses: " + err.Error()), nil
				}
				var ids []int64
				for _, g := range granted {
					if g.Type == "m365" && g.Enabled {
						ids = append(ids, g.ID)
					}
				}
				switch len(ids) {
				case 0:
					return actool.Errorf("no Microsoft 365 access is granted to this task. Record a request_access for it and continue with other evidence."), nil
				case 1:
					a.AccessID = ids[0]
				default:
					return actool.Errorf("several Microsoft 365 accesses are granted to this task: pass access_id (see list_accesses)"), nil
				}
			}
			from, err := parseM365Time(a.From, false)
			if err != nil {
				return actool.Errorf("from: " + err.Error()), nil
			}
			to, err := parseM365Time(a.To, true)
			if err != nil {
				return actool.Errorf("to: " + err.Error()), nil
			}
			c, err := m365Runner.Start(taskID, a.AccessID, m365.Request{UPN: a.UPN, From: from, To: to, Sources: a.Sources}, t.worker)
			if err != nil {
				if errors.Is(err, db.ErrM365NotAuthorized) {
					return actool.Errorf(err.Error() + ". Record a request_access for it and continue with other evidence."), nil
				}
				return actool.Errorf("m365_collect refused: " + err.Error()), nil
			}
			out := m365CollectionView(c)
			out["next"] = "Running in the background. Poll m365_collection_status with this id (not more often than every few minutes); work on other evidence meanwhile."
			return jsonResult(out)
		})
}

func (t *ToolSet) m365CollectionStatus() actool.CoreTool {
	return readTool(
		"m365_collection_status",
		"Show this task's Microsoft 365 collections (or one by id) with their status, progress, evidence path and, when finished, the result of each source (ok / empty / forbidden = the app lacks that permission or licence / error / partial). Also shows the authorization the operator recorded (custodians and date range).\n"+
			"Returns: {authorization, collections:[{id, upn, from, to, status, progress, path, sources_result}]}.",
		obj(map[string]any{
			"id": map[string]any{"type": "integer", "description": "optional collection id; empty lists all"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if m365Runner == nil {
				return actool.Errorf("m365_collection_status is not available: the Microsoft 365 connector is not enabled on this server"), nil
			}
			taskID, why := t.operatorRequestTaskID()
			if taskID <= 0 {
				return actool.Errorf("m365_collection_status " + why), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			out := map[string]any{}
			if auth, err := m365Runner.DB.M365AuthorizationFor(taskID); err == nil {
				out["authorization"] = map[string]any{"custodians": auth.Custodians, "from": auth.From, "to": auth.To}
			} else {
				out["authorization"] = nil
				out["note"] = db.ErrM365NotAuthorized.Error()
			}
			if a.ID > 0 {
				c, err := m365Runner.DB.M365CollectionByID(taskID, a.ID)
				if err != nil {
					return actool.Errorf("no collection with that id in this task"), nil
				}
				out["collections"] = []any{m365CollectionView(c)}
				return jsonResult(out)
			}
			list, err := m365Runner.DB.M365Collections(taskID)
			if err != nil {
				return actool.Errorf("list collections: " + err.Error()), nil
			}
			views := make([]any, 0, len(list))
			for _, c := range list {
				views = append(views, m365CollectionView(c))
			}
			out["collections"] = views
			return jsonResult(out)
		})
}

// parseM365Time accepts RFC 3339 or a date; a date as the end of a range means
// the end of that day.
func parseM365Time(s string, end bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}, errors.New("use RFC 3339 (2026-03-01T00:00:00Z) or a date (2026-03-01)")
	}
	if end {
		return d.Add(24*time.Hour - time.Second), nil
	}
	return d, nil
}
