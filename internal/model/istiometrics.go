package model

import (
	"fmt"
	"regexp"
	"strings"
)

// IstioMetrics counts the requests or connections of a mesh waypoint in
// Istio's standard metrics, such as istio_requests_total.
type IstioMetrics struct {
	// destination_service, such as web.shop.svc.cluster.local.
	Service string `json:"service"`
	// destination_service_name and destination_service_namespace.
	ServiceName      string `json:"serviceName"`
	ServiceNamespace string `json:"serviceNamespace"`
	// Changes to single metrics, applied in order.
	Overrides []IstioMetricOverride `json:"overrides,omitempty"`
}

type IstioMetricOverride struct {
	// Name without the prefix istio_, such as requests_total. Empty: all.
	Metric string `json:"metric,omitempty"`
	// Do not write the metric.
	Drop bool `json:"drop,omitempty"`
	// Labels set to a template.
	Labels []IstioMetricLabel `json:"labels,omitempty"`
	// Labels left out.
	RemovedLabels []string `json:"removedLabels,omitempty"`
}

type IstioMetricLabel struct {
	Name string `json:"name"`
	// Template.
	Value string `json:"value"`
}

var metricLabelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// MetricLabelName reports whether Prometheus takes s as a label's name.
func MetricLabelName(s string) bool {
	return metricLabelName.MatchString(s) && !strings.HasPrefix(s, "__")
}

func (m *IstioMetrics) validate(es *FieldErrors, path string) {
	if m == nil {
		return
	}
	for i, o := range m.Overrides {
		for j, l := range o.Labels {
			if !MetricLabelName(l.Name) {
				es.add(fmt.Sprintf("%s.overrides[%d].labels[%d].name", path, i, j), "must be a Prometheus label name")
			}
		}
	}
}
