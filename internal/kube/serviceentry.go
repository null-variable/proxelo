package kube

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

const (
	serviceEntriesPath = "/apis/networking.istio.io/v1/serviceentries"
	istioNetworking    = "networking.istio.io"
)

// serviceEntry is a host outside the cluster's Services that Istio's clients
// can call, through a waypoint as Services are.
type serviceEntry struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Hosts     []string `json:"hosts"`
		Addresses []string `json:"addresses,omitempty"`
		Ports     []struct {
			Number     int32  `json:"number"`
			Protocol   string `json:"protocol,omitempty"`
			Name       string `json:"name,omitempty"`
			TargetPort int32  `json:"targetPort,omitempty"`
		} `json:"ports,omitempty"`
		Resolution       string          `json:"resolution,omitempty"`
		Endpoints        []entryEndpoint `json:"endpoints,omitempty"`
		WorkloadSelector *struct{}       `json:"workloadSelector,omitempty"`
	} `json:"spec"`
	Status struct {
		// Those istiod gave the hosts of an entry without its own.
		Addresses []struct {
			Value string `json:"value"`
			Host  string `json:"host,omitempty"`
		} `json:"addresses,omitempty"`
	} `json:"status"`
}

type entryEndpoint struct {
	Address  string            `json:"address,omitempty"`
	Ports    map[string]int32  `json:"ports,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Weight   uint32            `json:"weight,omitempty"`
	Locality string            `json:"locality,omitempty"`
}

// entryHost is what a service made of a host of a ServiceEntry has besides.
type entryHost struct {
	// name is the ServiceEntry's.
	name       string
	resolution string
	endpoints  []entryEndpoint
	// targetPorts are those of the ports that name one.
	targetPorts map[int32]int32
	problems    string
}

// dynamicDNS reports whether each request names the host to look up.
func (e *entryHost) dynamicDNS() bool { return e != nil && e.resolution == "DYNAMIC_DNS" }

// passthrough reports whether requests are for the address their client
// called. A waypoint cannot send there: ztunnel takes its connections too, and
// leads those to an address of the ServiceEntry back to the waypoint.
func (e *entryHost) passthrough() bool {
	return e != nil && (e.resolution == "" || e.resolution == "NONE")
}

func (e *entryHost) targetPort(port int32) int32 {
	if p := e.targetPorts[port]; p != 0 {
		return p
	}
	return port
}

// hostname is the name clients call s by.
func (s service) hostname() string {
	if s.entry != nil {
		return s.Metadata.Name
	}
	return s.Metadata.Name + "." + s.Metadata.Namespace + ".svc.cluster.local"
}

// addEntries adds each host of the ServiceEntries to w.services, as
// "namespace/host", so that whatever applies to a Service behind a waypoint
// applies to it. The oldest entry of a namespace with a host keeps it.
func (w *world) addEntries() {
	for _, e := range sortedRoutes(w.serviceEntries, func(e *serviceEntry) objectMeta { return e.Metadata }) {
		var problems []string
		if e.Spec.WorkloadSelector != nil {
			problems = append(problems, "workloadSelector is not supported, only endpoints")
		}
		if slices.ContainsFunc(e.Spec.Endpoints, func(p entryEndpoint) bool { return strings.HasPrefix(p.Address, "unix:") }) {
			problems = append(problems, "unix socket endpoints are not supported")
		}
		for _, host := range e.Spec.Hosts {
			host = strings.ToLower(host)
			h := &entryHost{name: e.Metadata.Name, resolution: e.Spec.Resolution, endpoints: e.Spec.Endpoints, targetPorts: map[int32]int32{}}
			s := service{Metadata: e.Metadata, entry: h}
			s.Metadata.Name = host
			for _, p := range e.Spec.Ports {
				sp := servicePort{Name: p.Name, Port: p.Number, AppProtocol: strings.ToLower(p.Protocol)}
				if sp.AppProtocol == "udp" {
					sp.Protocol = "UDP"
				}
				s.Spec.Ports = append(s.Spec.Ports, sp)
				if p.TargetPort != 0 {
					h.targetPorts[p.Number] = p.TargetPort
				}
			}
			s.Spec.ClusterIPs = slices.Clone(e.Spec.Addresses)
			if len(s.Spec.ClusterIPs) == 0 {
				for _, a := range e.Status.Addresses {
					if a.Host == "" || strings.EqualFold(a.Host, host) {
						s.Spec.ClusterIPs = append(s.Spec.ClusterIPs, a.Value)
					}
				}
			}
			own := slices.Clone(problems)
			if h.passthrough() {
				own = append(own, "resolution NONE is not supported: ztunnel would lead the waypoint's connections back to it")
			}
			if h.dynamicDNS() && !strings.HasPrefix(host, "*.") {
				own = append(own, "resolution DYNAMIC_DNS needs a wildcard host, not "+host)
			}
			h.problems = strings.Join(own, "; ")
			if _, ok := w.services[s.Metadata.key()]; !ok {
				w.services[s.Metadata.key()] = s
				w.entryHosts[host] = append(w.entryHosts[host], s.Metadata.key())
			}
		}
	}
}

// hostKey is the key in w.services of the host an object of namespace ns
// names: a Service, else a ServiceEntry's host, of its own namespace first.
func (b *builder) hostKey(host, ns string) (string, bool) {
	key, ok := istioHost(host, ns)
	if _, found := b.w.services[key]; found {
		return key, true
	}
	host = strings.ToLower(host)
	if keys := b.w.entryHosts[host]; len(keys) > 0 {
		if slices.Contains(keys, ns+"/"+host) {
			return ns + "/" + host, true
		}
		return keys[0], true
	}
	return key, ok
}

// addressPort is ip:port, or ip/bits:port for a block.
func addressPort(ip string, port int32) string {
	p, err := netip.ParsePrefix(ip)
	switch {
	case err != nil:
		return netJoin(ip, port)
	case p.IsSingleIP():
		return netJoin(p.Addr().String(), port)
	case p.Addr().Is6():
		return fmt.Sprintf("[%s]/%d:%d", p.Addr(), p.Bits(), port)
	}
	return fmt.Sprintf("%s:%d", p, port)
}

// entryTargets sets where u, the upstream of be, a host of a ServiceEntry,
// sends to; the error is for none.
func entryTargets(u *model.UpstreamSpec, svc service, be backend) string {
	e := svc.entry
	i := slices.IndexFunc(svc.Spec.Ports, func(p servicePort) bool { return p.Port == be.port })
	if i < 0 {
		return fmt.Sprintf("ServiceEntry %s/%s has no port %d", be.ns, e.name, be.port)
	}
	if e.passthrough() {
		return fmt.Sprintf("ServiceEntry %s/%s has resolution NONE, which is not supported", be.ns, e.name)
	}
	if e.dynamicDNS() {
		u.Dynamic, u.SystemResolver = true, true
		return ""
	}
	endpoints := e.endpoints
	if len(endpoints) == 0 && strings.HasPrefix(e.resolution, "DNS") {
		endpoints = []entryEndpoint{{Address: be.name}}
	}
	for _, p := range endpoints {
		if p.Address == "" || strings.HasPrefix(p.Address, "unix:") || !hasLabels(p.Labels, be.podLabels) {
			continue
		}
		port := p.Ports[svc.Spec.Ports[i].Name]
		if port == 0 {
			port = e.targetPort(be.port)
		}
		t := model.Target{Address: netJoin(p.Address, port), Weight: max(p.Weight, 1), Service: be.ns + "/" + be.name}
		if _, err := netip.ParseAddr(p.Address); err != nil {
			t.Resolve = true
		}
		_, t.Zone = entryLocality(p.Locality)
		u.Targets = append(u.Targets, t)
	}
	if len(u.Targets) == 0 {
		return fmt.Sprintf("ServiceEntry %s/%s has no endpoints", be.ns, e.name)
	}
	return ""
}

// entryLocality splits a "region/zone/subzone". A region alone is a zone of
// its own name, which no node is in.
func entryLocality(locality string) (region, zone string) {
	l := strings.Split(locality, "/")
	if len(l) > 1 && l[1] != "" {
		return l[0], l[1]
	}
	return l[0], l[0]
}

// hasLabels reports whether labels have every one of want ("key=value").
func hasLabels(labels map[string]string, want []string) bool {
	return !slices.ContainsFunc(want, func(kv string) bool {
		k, v, _ := strings.Cut(kv, "=")
		got, ok := labels[k]
		return !ok || got != v
	})
}

// dynamicTarget is the target of requests, or of connections, to be when
// they name the host to look up; "" for a backend with fixed ones. A name
// the ServiceEntry's host does not cover gives an invalid target: clients
// choose the name, and must not reach others by it.
func (b *builder) dynamicTarget(be backend) string {
	e := b.w.services[be.ns+"/"+be.name].entry
	if !e.dynamicDNS() {
		return ""
	}
	port := e.targetPort(be.port)
	source := "$host"
	if be.l4 {
		source = "$ssl_preread_server_name"
	}
	return b.lookup(fmt.Sprintf("dns/%s/%s/%d", source, be.name, port), model.LookupSpec{Type: model.LookupMap, Source: source, Map: &model.MapTable{
		Entries: []model.MapEntry{{Match: model.MapRegexCI, Key: wildcardRegex(be.name), Value: fmt.Sprintf("%s:%d", source, port)}},
	}})
}

// wildcardRegex matches the names a host such as *.example.com covers.
func wildcardRegex(host string) string {
	if rest, ok := strings.CutPrefix(host, "*"); ok {
		return "^[a-z0-9_.-]+" + regexp.QuoteMeta(rest) + "$"
	}
	return "^" + regexp.QuoteMeta(host) + "$"
}
