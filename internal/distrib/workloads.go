package distrib

import (
	"slices"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"
	"google.golang.org/protobuf/proto"
)

// workloadBatch is how many workloads one message has at most.
const workloadBatch = 500

// workloadSet is the pods behind addresses, for the proxies of some pools.
type workloadSet struct {
	pools []string
	// byAddress has a nil workload for an address that lost its own, so that
	// connected proxies are told.
	byAddress map[string]workloadEntry
	version   uint64
}

type workloadEntry struct {
	workload *distribv1.Workload
	version  uint64
}

// SetWorkloads replaces the workloads known by address and sends what
// changed to the proxies of pools, also to each that connects later. Others
// get none: they have no use for the names of a cluster's pods.
func (d *Distributor) SetWorkloads(pools []string, workloads map[string]*distribv1.Workload) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := &d.workloads
	next := s.version + 1
	changed := !slices.Equal(s.pools, pools)
	if s.byAddress == nil {
		s.byAddress = map[string]workloadEntry{}
	}
	for a, w := range workloads {
		if !proto.Equal(s.byAddress[a].workload, w) {
			s.byAddress[a] = workloadEntry{w, next}
			changed = true
		}
	}
	for a, e := range s.byAddress {
		if e.workload != nil && workloads[a] == nil {
			s.byAddress[a] = workloadEntry{nil, next}
			changed = true
		}
	}
	if !changed {
		return
	}
	s.pools, s.version = slices.Clone(pools), next
	for _, n := range d.nodes {
		select {
		case n.wake <- struct{}{}:
		default:
		}
	}
}

// takeWorkloads returns what of s the proxy has not been sent and marks it
// sent. Callers hold d.mu.
func (n *node) takeWorkloads(s *workloadSet) []*distribv1.Workloads {
	if n.sentWorkloads == s.version || !slices.ContainsFunc(s.pools, func(p string) bool { return InPool(n.status.NodeID, p) }) {
		return nil
	}
	first := n.sentWorkloads == 0
	msg := &distribv1.Workloads{Replace: first}
	out := []*distribv1.Workloads{msg}
	for a, e := range s.byAddress {
		if e.version <= n.sentWorkloads || first && e.workload == nil {
			continue
		}
		if len(msg.Workloads)+len(msg.Removed) == workloadBatch {
			msg = &distribv1.Workloads{}
			out = append(out, msg)
		}
		if e.workload == nil {
			msg.Removed = append(msg.Removed, a)
			continue
		}
		w := proto.CloneOf(e.workload)
		w.Addresses = []string{a}
		msg.Workloads = append(msg.Workloads, w)
	}
	n.sentWorkloads = s.version
	return out
}
