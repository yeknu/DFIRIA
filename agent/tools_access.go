package agent

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Autumn-27/artex/access"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// list_accesses (DFIRIA): the client accesses the operator granted to this
// task. The agent sees what each access is and which tool uses it, never its
// credentials: the server opens the connection when a tool names the access.
func (t *ToolSet) listAccesses() actool.CoreTool {
	return readTool(
		"list_accesses",
		"List the accesses to the client's infrastructure that the operator granted to this task (for example a Microsoft 365 tenant), with the client they belong to and the tool that uses each one. Credentials are never shown: tools take the access_id and the server opens the connection. Use only these accesses; if the investigation needs one that is not listed, record it with request_access and keep working.\n"+
			"Returns: {client: {name, domains}, accesses:[{id, type, name, description, enabled, how_to_use}]}.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if m365Runner == nil || m365Runner.DB == nil {
				return actool.Errorf("list_accesses is not available on this server"), nil
			}
			taskID, why := t.operatorRequestTaskID()
			if taskID <= 0 {
				return actool.Errorf("list_accesses " + why), nil
			}
			d := m365Runner.DB
			out := map[string]any{}
			client, err := d.TaskClient(taskID)
			if errors.Is(err, db.ErrTaskHasNoClient) {
				out["client"] = nil
				out["accesses"] = []any{}
				out["note"] = "This task is not assigned to a client, so no access can be used. Ask the operator (ask_case_question) if accesses are expected."
				return jsonResult(out)
			}
			if err != nil {
				return actool.Errorf("load the task's client: " + err.Error()), nil
			}
			out["client"] = map[string]any{"name": client.Name, "domains": client.Domains}
			list, err := d.TaskAccesses(taskID)
			if err != nil {
				return actool.Errorf("list accesses: " + err.Error()), nil
			}
			views := make([]any, 0, len(list))
			for _, a := range list {
				v := map[string]any{"id": a.ID, "type": a.Type, "name": a.Name, "description": a.Description, "enabled": a.Enabled}
				if tpl, ok := access.Get(a.Type); ok {
					v["how_to_use"] = tpl.AgentHint
				}
				views = append(views, v)
			}
			out["accesses"] = views
			if len(views) == 0 {
				out["note"] = "No access is granted to this task yet."
			}
			return jsonResult(out)
		})
}
