package distrib

import (
	"fmt"
	"log/slog"
	"testing"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"
)

func TestWorkloads(t *testing.T) {
	d := New(slog.New(slog.DiscardHandler))
	node := func(id string) *node { return &node{status: NodeStatus{NodeID: id}} }
	a, other := node("gw-a/1"), node("edge")
	all := map[string]*distribv1.Workload{}
	for i := range workloadBatch + 1 {
		all[fmt.Sprintf("10.0.%d.%d", i/250, i%250)] = &distribv1.Workload{Name: "w"}
	}
	d.SetWorkloads([]string{"gw-a"}, all)
	got := a.takeWorkloads(&d.workloads)
	if len(got) != 2 || !got[0].Replace || got[1].Replace || len(got[0].Workloads)+len(got[1].Workloads) != len(all) {
		t.Fatalf("first: %d messages", len(got))
	}
	if got := other.takeWorkloads(&d.workloads); got != nil {
		t.Errorf("sent to a node that is no waypoint: %v", got)
	}
	d.SetWorkloads([]string{"gw-a"}, all)
	if got := a.takeWorkloads(&d.workloads); got != nil {
		t.Errorf("sent again: %v", got)
	}
	next := map[string]*distribv1.Workload{"10.0.0.0": {Name: "x"}}
	for k, v := range all {
		if k != "10.0.0.0" && k != "10.0.0.1" {
			next[k] = v
		}
	}
	d.SetWorkloads([]string{"gw-a"}, next)
	got = a.takeWorkloads(&d.workloads)
	if len(got) != 1 || got[0].Replace || len(got[0].Workloads) != 1 || got[0].Workloads[0].Name != "x" ||
		got[0].Workloads[0].Addresses[0] != "10.0.0.0" || len(got[0].Removed) != 1 || got[0].Removed[0] != "10.0.0.1" {
		t.Errorf("changes: %v", got)
	}
	// One that connects now is not told of what it never had.
	late := 0
	for _, m := range node("gw-a/2").takeWorkloads(&d.workloads) {
		late += len(m.Workloads)
		if len(m.Removed) != 0 {
			t.Errorf("removed: %v", m.Removed)
		}
	}
	if late != len(next) {
		t.Errorf("a later node got %d of %d", late, len(next))
	}
}
