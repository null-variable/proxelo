package kube

import (
	"fmt"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// IngressController is the IngressClass controller value Proxelo answers
// to.
const IngressController = "proxelo.io/ingress-controller"

// ingressClasses are the names of the IngressClasses with Proxelo's
// controller; def is set when one of them is the cluster default.
func ingressClasses(w *world) (names map[string]bool, def bool) {
	names = map[string]bool{}
	for _, c := range w.ingressClasses {
		if c.Spec.Controller != IngressController {
			continue
		}
		names[c.Metadata.Name] = true
		if c.Metadata.Annotations["ingressclass.kubernetes.io/is-default-class"] == "true" {
			def = true
		}
	}
	return names, def
}

// ours reports whether the Ingress belongs to an IngressClass of Proxelo.
func ingressOurs(in ingress, names map[string]bool, def bool) bool {
	if c := in.Spec.IngressClassName; c != nil {
		return names[*c]
	}
	if c, ok := in.Metadata.Annotations["kubernetes.io/ingress.class"]; ok {
		return names[c]
	}
	return def
}

// ingresses adds the Ingresses of Proxelo's classes, oldest first so the
// first one to claim a host and path keeps it, and returns a problem per
// Ingress key ("" when it was converted whole).
func (b *builder) ingresses(httpPort, httpsPort int32) map[string]string {
	names, def := ingressClasses(b.w)
	var ours []ingress
	for _, in := range b.w.ingresses {
		if ingressOurs(in, names, def) {
			ours = append(ours, in)
		}
	}
	slices.SortStableFunc(ours, func(a, c ingress) int {
		if d := a.Metadata.CreationTimestamp.Compare(c.Metadata.CreationTimestamp); d != 0 {
			return d
		}
		return strings.Compare(a.Metadata.key(), c.Metadata.key())
	})
	problems := map[string]string{}
	for _, in := range ours {
		problems[in.Metadata.key()] = strings.Join(b.ingress(in, httpPort, httpsPort), "; ")
	}
	return problems
}

func (b *builder) ingress(in ingress, httpPort, httpsPort int32) []string {
	ns := in.Metadata.Namespace
	source := "Ingress/" + in.Metadata.key()
	var problems []string
	note := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	// The size is for the routes below; a wrong one is told once.
	if p := limitBody(&model.RouteSpec{}, in.Metadata); !p.ok() {
		note("%s", p.message)
	}

	// TLS hosts and the Secret each takes.
	tlsCert := map[string]*model.Certificate{}
	for _, t := range in.Spec.TLS {
		if t.SecretName == "" {
			note("tls without secretName is not supported")
			continue
		}
		c, err := b.cert(ns, t.SecretName, source)
		if err != "" {
			note("%s", err)
			continue
		}
		for _, h := range t.Hosts {
			if _, ok := tlsCert[h]; !ok {
				tlsCert[h] = c
			}
		}
	}
	listeners := func(host string) []*model.Listener {
		plain, ok := b.listener("", httpPort, false)
		var out []*model.Listener
		if ok {
			out = append(out, plain)
		}
		if c, ok := tlsCert[host]; ok {
			if l, ok := b.listener("", httpsPort, true); ok {
				s := b.site(l, host)
				b.addCert(l, s, c)
				out = append(out, l)
			}
		}
		return out
	}

	type path struct {
		host, kind, value string
		be                ingressBackend
	}
	var paths []path
	for _, r := range in.Spec.Rules {
		if r.HTTP == nil {
			continue
		}
		if r.Host != "" && !model.IsHostname(r.Host) && !(strings.HasPrefix(r.Host, "*.") && model.IsHostname(r.Host[2:])) {
			note("host %q is not a hostname", r.Host)
			continue
		}
		for _, p := range r.HTTP.Paths {
			paths = append(paths, path{r.Host, p.PathType, p.Path, p.Backend})
		}
	}
	if be := in.Spec.DefaultBackend; be != nil {
		paths = append(paths, path{"", "Prefix", "/", *be})
	}
	for _, p := range paths {
		if p.kind == "" {
			p.kind = "ImplementationSpecific"
		}
		if !strings.HasPrefix(cmpOr(p.value, "/"), "/") {
			note("path %q must start with /", p.value)
			continue
		}
		svc := p.be.Service
		if svc == nil {
			note("resource backends are not supported")
			continue
		}
		port := svc.Port.Number
		if port == 0 {
			// A named Service port.
			s, ok := b.w.services[ns+"/"+svc.Name]
			if !ok {
				note("Service %s/%s not found", ns, svc.Name)
				continue
			}
			for _, sp := range s.Spec.Ports {
				if sp.Name == svc.Port.Name {
					port = sp.Port
				}
			}
			if port == 0 {
				note("Service %s/%s has no port named %q", ns, svc.Name, svc.Port.Name)
				continue
			}
		}
		up, err := b.upstream([]backend{{ns: ns, name: svc.Name, port: port, weight: 1}}, source)
		if err != "" {
			note("%s", err)
			continue
		}
		for _, l := range listeners(p.host) {
			s := b.site(l, p.host)
			for _, m := range pathMatches(p.kind, cmpOr(p.value, "/")) {
				spec := model.RouteSpec{Action: model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: up, Buffering: unbuffered()}}}
				limitBody(&spec, in.Metadata)
				if !b.route(s, model.Match{Path: m}, spec, specificity(p.host), source, source) {
					note("%s %s on %s is served by an older Ingress", p.kind, cmpOr(p.value, "/"), hostOrAll(p.host))
				}
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

func hostOrAll(h string) string {
	if h == "" {
		return "every host"
	}
	return h
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
