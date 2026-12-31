package compile

import (
	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"

	"github.com/null-variable/proxelo/internal/model"
)

func istioMetrics(m *model.IstioMetrics) *snapshotv1.IstioMetrics {
	if m == nil {
		return nil
	}
	out := &snapshotv1.IstioMetrics{Service: m.Service, ServiceName: m.ServiceName, ServiceNamespace: m.ServiceNamespace}
	for _, o := range m.Overrides {
		to := &snapshotv1.IstioMetricOverride{Metric: o.Metric, Drop: o.Drop, RemovedLabels: o.RemovedLabels}
		for _, l := range o.Labels {
			to.Labels = append(to.Labels, &snapshotv1.IstioMetricLabel{Name: l.Name, Value: l.Value})
		}
		out.Overrides = append(out.Overrides, to)
	}
	return out
}
