package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

func TestTrafficScopeKeepsTaskRunsToTheirOwnTask(t *testing.T) {
	cases := []struct {
		name string
		ri   agent.RunInfo
		want int64
	}{
		{"worker of task 86", agent.RunInfo{TaskID: 86, ExplorationID: 9, IntentID: 5440}, 86},
		{"planner of task 86", agent.RunInfo{TaskID: 86, ExplorationID: 9}, 86},
		{"task run that also carries a session", agent.RunInfo{TaskID: 86, SessionID: "s"}, 86},
		{"operator console chat", agent.RunInfo{SessionID: "conv-1"}, traffic.AllTasks},
		{"no run info", agent.RunInfo{}, 0},
	}
	for _, c := range cases {
		if got := trafficScope(c.ri); got != c.want {
			t.Errorf("%s: trafficScope = %d, want %d", c.name, got, c.want)
		}
	}
}
