package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// DFIRIA: hosts and accounts registered by a task are visible to that task
// through list_assets, and a finding linked to them shows them in the
// findings asset tree.
func TestInsertAndListHostAccountAssets(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	host, user := "dfirdc"+suffix, "dfiruser"+suffix

	task, err := d.CreateTaskWithOptions("incident assets", "suspicious logons on the domain controller", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTaskWithOptions("unrelated case", "another incident without these assets", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE (type='host' AND hostname=$1) OR (type='account' AND account LIKE $2) OR (type='ip' AND ip='198.51.100.88')`, host, "%"+user)
	})

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	out := callInsertAssets(t, ts, map[string]any{"assets": []any{
		map[string]any{"type": "host", "hostname": strings.ToUpper(host) + ".corp.local", "ip": "198.51.100.88", "os": "Windows Server 2022", "role": "domain controller"},
		map[string]any{"type": "account", "account": `CORP\` + user, "account_type": "service", "privileged": true, "hosts": []string{host}},
		map[string]any{"type": "host", "hostname": "10.9.9.9"},
		map[string]any{"type": "account", "account": "x", "account_type": "superuser"},
	}})
	results, _ := out["results"].([]any)
	errs, _ := out["errors"].([]any)
	if len(results) != 2 || len(errs) != 2 {
		t.Fatalf("want 2 inserted and 2 refused, got %v", out)
	}
	hostID := int64(results[0].(map[string]any)["id"].(float64))

	list := func(ts *ToolSet, typ string) []any {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"dsl": suffix, "type": typ})
		res, err := ts.listAssets().Call(context.Background(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("list_assets: %v %s", err, res.Flatten())
		}
		var got map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &got)
		items, _ := got["assets"].([]any)
		return items
	}
	if hosts := list(ts, "host"); len(hosts) != 1 || hosts[0].(map[string]any)["hostname"] != host {
		t.Fatalf("this task must see its host: %v", hosts)
	}
	if accts := list(ts, "account"); len(accts) != 1 || accts[0].(map[string]any)["account"] != `corp\`+user {
		t.Fatalf("this task must see its account: %v", accts)
	}
	otherTS := NewToolSet(d.Exploration(other.ExplorationID), "worker-1")
	otherTS.SetTaskID(other.ID)
	otherTS.SetAssetStore(d.Assets(), d.Companies())
	if hosts := list(otherTS, "host"); len(hosts) != 0 {
		t.Fatalf("an unrelated task must not see the host: %v", hosts)
	}

	// A finding linked to the host shows it, labelled by hostname, in the asset tree.
	intent := addGuardNode(t, ts.ts, db.KindIntent, map[string]any{"text": "review logons"}, "running")
	res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"Credential access","severity":"high","name":"DCSync from service account","summary":"DCSync on %s","intent_id":%d,"asset_ids":[%d],"force_register":true}`, host, intent, hostID))
	if res.IsError {
		t.Fatalf("report_finding: %s", res.Flatten())
	}
	tree, err := d.BuildFindingAssetTree(db.FindingFilter{TaskID: fmt.Sprint(task.ID)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range tree.Nodes {
		if n.Kind == "host" && n.Label == host {
			found = true
		}
	}
	if !found {
		t.Fatalf("finding asset tree must contain the host node: %+v", tree.Nodes)
	}
}
