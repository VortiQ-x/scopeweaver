package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Two tasks hit the same host; task 71 sends a body big enough to spill to a blob.
func taskScopedStore(t *testing.T) (tr *Traffic, ownID, otherID, otherBlob string) {
	t.Helper()
	tr, _ = openTraffic(t)
	authorize(t, tr, "10.0.0.8:1", basicAuth("task-70"))
	authorize(t, tr, "10.0.0.9:1", basicAuth("task-71"))
	tr.record(newFlow("target.example", "POST", "/own", []byte(`{"q":1}`), []byte(`{"ok":1}`), withClient(clientConn(t, "10.0.0.8:1"))))
	big := []byte(`{"email":"victim@example.com","password":"` + strings.Repeat("s", maxInlineBody+10) + `"}`)
	tr.record(newFlow("target.example", "POST", "/api/auth/token/", big, []byte(`{"access":"tok"}`), withClient(clientConn(t, "10.0.0.9:1"))))
	q := func(path string) string {
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url LIKE ?`, "%"+path).Scan(&id); err != nil {
			t.Fatalf("id for %s: %v", path, err)
		}
		return id
	}
	ownID, otherID = q("/own"), q("/api/auth/token/")
	if err := tr.DB().QueryRow(`SELECT hash FROM blob_refs WHERE exchange_id=?`, otherID).Scan(&otherBlob); err != nil {
		t.Fatalf("task 71 body should spill to a blob: %v", err)
	}
	return tr, ownID, otherID, otherBlob
}

func callTool(t *testing.T, tools []actool.CoreTool, name string, in map[string]any) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	for _, tool := range tools {
		if tool.Name() == name {
			r, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return r
		}
	}
	t.Fatalf("tool %s not found", name)
	return actool.Result{}
}

func resultText(r actool.Result) string {
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func TestTrafficSearchOnlyReturnsTheCallingTasksTraffic(t *testing.T) {
	tr, ownID, otherID, _ := taskScopedStore(t)

	r := callTool(t, tr.TaskTools(70), "traffic_search", map[string]any{"host": "target.example", "limit": 10})

	got := resultText(r)
	if r.IsError || !strings.Contains(got, ownID) || strings.Contains(got, otherID) {
		t.Fatalf("task 70 search = %q (error=%v), want only %s", got, r.IsError, ownID)
	}
}

func TestTrafficGetRefusesAnotherTasksExchange(t *testing.T) {
	tr, ownID, otherID, _ := taskScopedStore(t)
	tools := tr.TaskTools(70)

	if r := callTool(t, tools, "traffic_get", map[string]any{"id": otherID}); !r.IsError || strings.Contains(resultText(r), "victim@example.com") {
		t.Fatalf("task 70 reading task 71's exchange = %q (error=%v), want refusal", resultText(r), r.IsError)
	}
	if r := callTool(t, tools, "traffic_get", map[string]any{"id": ownID}); r.IsError {
		t.Fatalf("task 70 reading its own exchange failed: %s", resultText(r))
	}
}

func TestTrafficBlobRefusesAnotherTasksBody(t *testing.T) {
	tr, _, _, otherBlob := taskScopedStore(t)

	if r := callTool(t, tr.TaskTools(70), "traffic_blob", map[string]any{"hash": otherBlob}); !r.IsError {
		t.Fatalf("task 70 reading task 71's blob = %q, want refusal", resultText(r))
	}
	if r := callTool(t, tr.TaskTools(71), "traffic_blob", map[string]any{"hash": otherBlob}); r.IsError {
		t.Fatalf("task 71 reading its own blob failed: %s", resultText(r))
	}
}

func TestTrafficToolsWithoutATaskRefuse(t *testing.T) {
	tr, ownID, _, _ := taskScopedStore(t)
	tools := tr.Tools()

	for name, in := range map[string]map[string]any{
		"traffic_search": {"host": "target.example"},
		"traffic_get":    {"id": ownID},
	} {
		if r := callTool(t, tools, name, in); !r.IsError {
			t.Errorf("%s without a task = %q, want refusal", name, resultText(r))
		}
	}
}

func TestTrafficToolsForTheConsoleSeeEveryTask(t *testing.T) {
	tr, ownID, otherID, otherBlob := taskScopedStore(t)
	tools := tr.TaskTools(AllTasks)

	got := resultText(callTool(t, tools, "traffic_search", map[string]any{"host": "target.example", "limit": 10}))
	if !strings.Contains(got, ownID) || !strings.Contains(got, otherID) {
		t.Fatalf("console search = %q, want both tasks' exchanges", got)
	}
	if r := callTool(t, tools, "traffic_blob", map[string]any{"hash": otherBlob}); r.IsError {
		t.Fatalf("console blob read failed: %s", resultText(r))
	}
}
