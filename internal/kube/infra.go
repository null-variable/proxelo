package kube

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GatewayProxies has each Gateway run on proxies of its own: a Deployment
// and a Service per Gateway, whose pods join over the node port as members
// of the Gateway's node pool. The Gateway's listeners bind only there, so
// Gateways never contend for ports, and spec.infrastructure labels and
// annotations reach what runs them.
type GatewayProxies struct {
	// Proxy image, such as ghcr.io/null-variable/proxelo-proxy:0.1.7.
	Image      string
	PullPolicy string
	// host:port of the node port the pods dial, and its certificate's
	// fingerprint.
	Control, Fingerprint string
	// Type of each Gateway's Service: LoadBalancer, NodePort or ClusterIP.
	ServiceType string
	Replicas    int32
	// Extra proxy arguments, such as --drain 20.
	Args []string
	// Token makes a node token for pool, replacing any it had; Valid
	// checks one; Pools lists the pools with a token and Drop removes one.
	Token func(ctx context.Context, pool string) (string, error)
	Valid func(ctx context.Context, token, pool string) bool
	Pools func(ctx context.Context) ([]string, error)
	Drop  func(ctx context.Context, pool string) error
}

// poolPrefix starts the node pool of every Gateway's proxies.
const poolPrefix = "k8s-gw-"

// Labels on the objects made for a Gateway.
const (
	gatewayNameLabel = "gateway.networking.k8s.io/gateway-name"
	gatewayLabel     = "proxelo.io/gateway"
)

// gatewayPool is the node pool of a Gateway's proxies.
func gatewayPool(g *gateway) string {
	n := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(g.Metadata.Name), "-"), "-")
	if len(n) > 30 {
		n = strings.Trim(n[:30], "-")
	}
	return poolPrefix + n + "-" + hash(g.Metadata.key(), 10)
}

// infraName names the objects made for a Gateway in its namespace.
func infraName(g *gateway) string {
	n := "proxelo-" + g.Metadata.Name
	if len(n) <= 58 {
		return n
	}
	return strings.Trim(n[:49], "-.") + "-" + hash(g.Metadata.key(), 8)
}

// infraResult is the state of a Gateway's proxies, for its status.
type infraResult struct {
	addresses []gatewayAddress
	problem   problem
}

// infraKind is a kind of object made for each Gateway.
type infraKind struct {
	apiVersion, kind, collection string
}

var (
	infraServiceAccount = infraKind{"v1", "ServiceAccount", "/api/v1/namespaces/%s/serviceaccounts"}
	infraSecret         = infraKind{"v1", "Secret", "/api/v1/namespaces/%s/secrets"}
	infraService        = infraKind{"v1", "Service", "/api/v1/namespaces/%s/services"}
	infraDeployment     = infraKind{"apps/v1", "Deployment", "/apis/apps/v1/namespaces/%s/deployments"}
	// Deleted in this order: what uses an object before it.
	infraKinds = []infraKind{infraDeployment, infraService, infraSecret, infraServiceAccount}
)

func (ik infraKind) path(ns, name string) string {
	return fmt.Sprintf(ik.collection, ns) + "/" + name
}

// deploymentsPath lists the Deployments made for Gateways.
const deploymentsPath = "/apis/apps/v1/deployments?labelSelector=" + gatewayLabel

// infra keeps the proxies of each accepted Gateway, removes those of
// Gateways gone or no longer Proxelo's, and reports each one's state.
func (k *Controller) infra(ctx context.Context, w *world, gws map[string]*gatewayResult, http3 map[string][]gatewayListener) map[string]infraResult {
	gp := k.cfg.GatewayProxies
	out := map[string]infraResult{}
	want := map[string]bool{}  // namespace/name of the objects
	pools := map[string]bool{} // node pools in use
	var errs []error
	for i := range w.gateways {
		g := &w.gateways[i]
		r, ok := gws[g.Metadata.key()]
		if !ok || !r.rejected().ok() {
			continue
		}
		name, pool := infraName(g), gatewayPool(g)
		want[g.Metadata.Namespace+"/"+name] = true
		pools[pool] = true
		res := infraResult{}
		if err := k.ensureInfra(ctx, w, g, slices.Concat(r.extra, http3[g.Metadata.key()]), name, pool); err != nil {
			res.problem = problem{"Pending", "making the Gateway's proxies: " + err.Error()}
			if static, _ := staticAddresses(g); len(static) > 0 && errors.Is(err, errInvalid) {
				// The address asked for is taken or out of range: the
				// Gateway's fault, not the controller's.
				res.problem = problem{"AddressNotUsable", err.Error()}
			} else {
				errs = append(errs, err)
			}
			out[g.Metadata.key()] = res
			continue
		}
		res.addresses, res.problem = infraState(w, g.Metadata.Namespace, name, gp.serviceType(g))
		if clusterOnly(g) {
			for i := range res.addresses {
				res.addresses[i].Routability = routableCluster
			}
		}
		out[g.Metadata.key()] = res
	}
	// What was made for Gateways no longer here; owner references remove
	// it too once a Gateway is deleted, but not when its class changes.
	for _, d := range w.deployments {
		if want[d.Metadata.key()] || d.Metadata.Labels[ManagedLabel] != managedBy {
			continue
		}
		for _, ik := range infraKinds {
			if err := k.c.remove(ctx, ik.path(d.Metadata.Namespace, d.Metadata.Name)); err != nil {
				errs = append(errs, err)
			}
		}
		delete(k.infraApplied, d.Metadata.key())
		k.log.Info("gateway proxies removed", "deployment", d.Metadata.key())
	}
	if have, err := gp.Pools(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, p := range have {
			if strings.HasPrefix(p, poolPrefix) && !pools[p] {
				if err := gp.Drop(ctx, p); err != nil {
					errs = append(errs, err)
				}
				delete(k.poolTokens, p)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		k.log.Error("gateway proxies", "err", err)
	}
	return out
}

// infraState is a Gateway's addresses and, until its proxies serve, why it
// is not programmed.
func infraState(w *world, ns, name, serviceType string) ([]gatewayAddress, problem) {
	var addrs []gatewayAddress
	if s, ok := w.services[ns+"/"+name]; ok {
		if serviceType == "LoadBalancer" {
			for _, a := range s.Status.LoadBalancer.Ingress {
				if a.IP != "" {
					addrs = append(addrs, gatewayAddress{Type: "IPAddress", Value: a.IP})
				} else if a.Hostname != "" {
					addrs = append(addrs, gatewayAddress{Type: "Hostname", Value: a.Hostname})
				}
			}
		} else if ip := s.Spec.ClusterIP; ip != "" && ip != "None" {
			addrs = append(addrs, gatewayAddress{Type: "IPAddress", Value: ip})
		}
	}
	if len(addrs) == 0 {
		return nil, problem{"AddressNotAssigned", "the Gateway's Service " + name + " has no address yet"}
	}
	i := slices.IndexFunc(w.deployments, func(d deployment) bool { return d.Metadata.key() == ns+"/"+name })
	if i < 0 || w.deployments[i].Status.AvailableReplicas == 0 {
		return addrs, problem{"Pending", "no proxy of the Gateway is available yet"}
	}
	return addrs, problem{}
}

// reapply is how often the objects are applied again even unchanged, so
// one deleted by hand comes back.
const reapply = 10 * time.Minute

type applied struct {
	sig string
	at  time.Time
}

// serviceType is the type of g's Service.
func (gp *GatewayProxies) serviceType(g *gateway) string {
	if clusterOnly(g) || isWaypoint(g) {
		return "ClusterIP"
	}
	return gp.ServiceType
}

// ensureInfra applies the objects of a Gateway's proxies where they
// changed, are missing or were last applied long ago.
func (k *Controller) ensureInfra(ctx context.Context, w *world, g *gateway, extra []gatewayListener, name, pool string) error {
	gp := k.cfg.GatewayProxies
	ns := g.Metadata.Namespace
	tok, err := k.poolToken(ctx, ns, name, pool)
	if err != nil {
		return err
	}
	static, _ := staticAddresses(g)
	objs := infraObjects(g, extra, *gp, name, pool, tok, static)
	sig := mustJSON(objs)
	key := ns + "/" + name
	cur, hasSvc := w.services[key]
	// A Service's cluster IP never changes: one fixed elsewhere is made
	// anew.
	if gp.serviceType(g) != "LoadBalancer" && len(static) > 0 && hasSvc && cur.Spec.ClusterIP != static[0] {
		if err := k.c.remove(ctx, infraService.path(ns, name)); err != nil {
			return err
		}
		hasSvc = false
	}
	hasDep := slices.ContainsFunc(w.deployments, func(d deployment) bool { return d.Metadata.key() == key })
	if a, ok := k.infraApplied[key]; ok && a.sig == sig && hasSvc && hasDep && time.Since(a.at) < reapply {
		return nil
	}
	for i, ik := range []infraKind{infraServiceAccount, infraSecret, infraService, infraDeployment} {
		if err := k.c.apply(ctx, ik.path(ns, name), objs[i]); err != nil {
			return err
		}
	}
	if _, ok := k.infraApplied[key]; !ok {
		k.log.Info("gateway proxies applied", "gateway", g.Metadata.key(), "pool", pool)
	}
	k.infraApplied[key] = applied{sig, time.Now()}
	return nil
}

// poolToken is a valid node token of pool: the one known, the one in the
// Gateway's Secret, or a new one.
func (k *Controller) poolToken(ctx context.Context, ns, name, pool string) (string, error) {
	gp := k.cfg.GatewayProxies
	if t := k.poolTokens[pool]; t != "" && gp.Valid(ctx, t, pool) {
		return t, nil
	}
	var cur secret
	err := k.c.get(ctx, infraSecret.path(ns, name), &cur)
	if err != nil && !errors.Is(err, errNotFound) {
		return "", err
	}
	t := string(cur.Data["token"])
	if t == "" || !gp.Valid(ctx, t, pool) {
		if t, err = gp.Token(ctx, pool); err != nil {
			return "", err
		}
	}
	k.poolTokens[pool] = t
	return t, nil
}

// infraObjects are the ServiceAccount, Secret, Service and Deployment of a
// Gateway's proxies; extra are its ListenerSets' listeners.
func infraObjects(g *gateway, extra []gatewayListener, gp GatewayProxies, name, pool, token string, static []string) []map[string]any {
	ns := g.Metadata.Namespace
	sel := map[string]string{gatewayLabel: hash(g.Metadata.key(), 16)}
	labels := map[string]string{ManagedLabel: managedBy, gatewayLabel: sel[gatewayLabel]}
	if len(g.Metadata.Name) <= 63 {
		labels[gatewayNameLabel] = g.Metadata.Name
	}
	var annotations map[string]string
	if inf := g.Spec.Infrastructure; inf != nil {
		for k, v := range inf.Labels {
			if _, ours := labels[k]; !ours {
				labels[k] = v
			}
		}
		annotations = inf.Annotations
	}
	meta := func(ik infraKind) map[string]any {
		m := map[string]any{"name": name, "namespace": ns, "labels": labels,
			"ownerReferences": []map[string]any{{"apiVersion": gatewayGroup + "/v1", "kind": "Gateway", "name": g.Metadata.Name, "uid": g.Metadata.UID, "controller": true}}}
		if len(annotations) > 0 {
			m["annotations"] = annotations
		}
		return map[string]any{"apiVersion": ik.apiVersion, "kind": ik.kind, "metadata": m}
	}

	// One port per port and transport the listeners use.
	type port struct {
		Name       string `json:"name"`
		Port       int32  `json:"port"`
		TargetPort int32  `json:"targetPort,omitempty"`
		Protocol   string `json:"protocol"`
	}
	var svcPorts, podPorts []port
	seen := map[string]bool{}
	for _, ls := range slices.Concat(g.Spec.Listeners, extra) {
		if _, ok := protocolKinds[ls.Protocol]; !ok {
			continue
		}
		proto := "TCP"
		if ls.Protocol == "UDP" {
			proto = "UDP"
		}
		id := proto + "/" + strconv.Itoa(int(ls.Port))
		if seen[id] || ls.Port <= 0 {
			continue
		}
		seen[id] = true
		pn := strings.ToLower(proto) + "-" + strconv.Itoa(int(ls.Port))
		svcPorts = append(svcPorts, port{pn, ls.Port, ls.Port, proto})
		podPorts = append(podPorts, port{Name: fmt.Sprintf("p%d%s", ls.Port, strings.ToLower(proto[:1])), Port: ls.Port, Protocol: proto})
	}
	if isWaypoint(g) {
		svcPorts = append(svcPorts, port{"mesh", hbonePort, hbonePort, "TCP"})
	}
	slices.SortFunc(svcPorts, func(a, b port) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Protocol, b.Protocol))
	})
	slices.SortFunc(podPorts, func(a, b port) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Protocol, b.Protocol))
	})
	containerPorts := []map[string]any{}
	for _, p := range podPorts {
		containerPorts = append(containerPorts, map[string]any{"name": p.Name, "containerPort": p.Port, "protocol": p.Protocol})
	}
	containerPorts = append(containerPorts, map[string]any{"name": "metrics", "containerPort": 9145})

	sa := meta(infraServiceAccount)
	sa["automountServiceAccountToken"] = false

	sec := meta(infraSecret)
	sec["type"] = "Opaque"
	sec["data"] = map[string][]byte{"token": []byte(token), "fingerprint": []byte(gp.Fingerprint)}

	svc := meta(infraService)
	svcSpec := map[string]any{"type": gp.serviceType(g), "selector": sel, "ports": svcPorts}
	// A static address is the load balancer's, or else the cluster IP the
	// Gateway's status reports.
	if len(static) > 0 {
		if gp.serviceType(g) == "LoadBalancer" {
			svcSpec["loadBalancerIP"] = static[0]
		} else {
			svcSpec["clusterIP"] = static[0]
		}
	}
	svc["spec"] = svcSpec

	args := []string{"run", "--data", "/var/lib/proxelo",
		"--control", gp.Control, "--control-fingerprint-file", "/run/proxelo-node/fingerprint",
		"--node-id", pool + "/$(POD_NAME)", "--node-token-file", "/run/proxelo-node/token",
		"--metrics", "0.0.0.0:9145"}
	args = append(args, gp.Args...)
	podLabels := map[string]string{}
	for k, v := range labels {
		podLabels[k] = v
	}
	if isWaypoint(g) {
		podLabels[dataplaneLabel] = "ambient"
	}
	podMeta := map[string]any{"labels": podLabels}
	podAnnotations := maps.Clone(annotations)
	if _, ok := annotations[dnsCaptureAnnotation]; isWaypoint(g) && !ok {
		if podAnnotations == nil {
			podAnnotations = map[string]string{}
		}
		podAnnotations[dnsCaptureAnnotation] = "false"
	}
	if len(podAnnotations) > 0 {
		podMeta["annotations"] = podAnnotations
	}
	dep := meta(infraDeployment)
	dep["spec"] = map[string]any{
		"replicas": max(gp.Replicas, 1),
		"selector": map[string]any{"matchLabels": sel},
		"template": map[string]any{
			"metadata": podMeta,
			"spec": map[string]any{
				"serviceAccountName":           name,
				"automountServiceAccountToken": false,
				// The preStop sleep, --drain 20 and some time to spare.
				"terminationGracePeriodSeconds": 30,
				"securityContext": map[string]any{
					"runAsNonRoot": true, "runAsUser": 10001, "runAsGroup": 10001,
					"sysctls": []map[string]string{{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}},
				},
				"containers": []map[string]any{{
					"name": "proxy", "image": gp.Image, "imagePullPolicy": cmp.Or(gp.PullPolicy, "IfNotPresent"),
					"args": args,
					"env": []map[string]any{
						{"name": "POD_NAME", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "metadata.name"}}},
						// The node's zone, which Kubernetes copies to the pod
						// label (PodTopologyLabelsAdmission), for preferZone.
						{"name": "PROXELO_ZONE", "valueFrom": map[string]any{"fieldRef": map[string]string{"fieldPath": "metadata.labels['topology.kubernetes.io/zone']"}}},
					},
					"ports":          containerPorts,
					"readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/ready", "port": "metrics"}, "periodSeconds": 2},
					// New connections still come until every node, and ztunnel,
					// knows that the pod stops.
					"lifecycle": map[string]any{"preStop": map[string]any{"sleep": map[string]any{"seconds": 5}}},
					"volumeMounts": []map[string]any{
						{"name": "data", "mountPath": "/var/lib/proxelo"},
						{"name": "node", "mountPath": "/run/proxelo-node", "readOnly": true},
					},
					"securityContext": map[string]any{"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []string{"ALL"}}},
				}},
				"volumes": []map[string]any{
					{"name": "data", "emptyDir": map[string]any{}},
					{"name": "node", "secret": map[string]any{"secretName": name}},
				},
			},
		},
	}
	return []map[string]any{sa, sec, svc, dep}
}
