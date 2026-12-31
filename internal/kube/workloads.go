package kube

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"
)

// podsPath lists the pods Istio's metrics name.
const podsPath = "/api/v1/pods"

// podPage is how many pods one response has at most.
const podPage = 500

type pod struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		GenerateName    string            `json:"generateName"`
		ResourceVersion string            `json:"resourceVersion"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller bool   `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccountName string `json:"serviceAccountName"`
		HostNetwork        bool   `json:"hostNetwork"`
	} `json:"spec"`
	Status struct {
		Phase  string `json:"phase"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
	} `json:"status"`
}

func (p *pod) key() string { return p.Metadata.Namespace + "/" + p.Metadata.Name }

var cronJobName = regexp.MustCompile(`^(.+)-\d{8,10}$`)

// workloadName is the name of what runs p, found as istiod does.
func (p *pod) workloadName() string {
	l := p.Metadata.Labels
	if n, ok := l["service.istio.io/workload-name"]; ok {
		return n
	}
	if p.Metadata.GenerateName == "" {
		return p.Metadata.Name
	}
	for _, o := range p.Metadata.OwnerReferences {
		if !o.Controller {
			continue
		}
		switch o.Kind {
		case "ReplicaSet":
			for _, label := range []string{"pod-template-hash", "rollouts-pod-template-hash"} {
				if h := l[label]; h != "" && strings.HasSuffix(o.Name, h) {
					return strings.TrimSuffix(o.Name, "-"+h)
				}
			}
		case "ReplicationController":
			if n := l["deploymentconfig"]; n != "" {
				return n
			}
		case "Job":
			if m := cronJobName.FindStringSubmatch(o.Name); m != nil {
				return m[1]
			}
		}
		return cmp.Or(o.Name, p.Metadata.Name)
	}
	return p.Metadata.Name
}

func firstLabel(labels map[string]string, or string, names ...string) string {
	for _, n := range names {
		if v, ok := labels[n]; ok {
			return v
		}
	}
	return or
}

// workload is what Istio's metrics say of p. The labels app and version are
// the canonical ones there, whatever the pod's own say.
func (p *pod) workload(trustDomain, cluster string) *distribv1.Workload {
	name := p.workloadName()
	l := p.Metadata.Labels
	service := firstLabel(l, name, "service.istio.io/canonical-name", "app.kubernetes.io/name", "app")
	revision := firstLabel(l, "latest", "service.istio.io/canonical-revision", "app.kubernetes.io/version", "version")
	return &distribv1.Workload{
		Name: name, Namespace: p.Metadata.Namespace, App: service, Version: revision,
		CanonicalName: service, CanonicalRevision: revision, Cluster: cluster,
		Principal: fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", trustDomain, p.Metadata.Namespace, cmp.Or(p.Spec.ServiceAccountName, "default")),
	}
}

// workloads follows the cluster's pods once there is a waypoint, and hands
// them to its proxies.
type workloads struct {
	c    *Client
	send func(pools []string, w map[string]*distribv1.Workload)
	warn func(err error)

	start sync.Once
	mu    sync.Mutex
	// synced is set once pods has all of them.
	synced         bool
	pods           map[string]*pod
	pools          []string
	trust, cluster string
	waypoints      podWaypoints
	wake           chan struct{}
}

func newWorkloads(c *Client, send func([]string, map[string]*distribv1.Workload), warn func(error)) *workloads {
	return &workloads{c: c, send: send, warn: warn, pods: map[string]*pod{}, wake: make(chan struct{}, 1)}
}

// serve names the pools of the waypoints there are.
func (w *workloads) serve(ctx context.Context, pools []string, trustDomain, cluster string, waypoints podWaypoints) {
	if w.send == nil {
		return
	}
	w.mu.Lock()
	changed := !slices.Equal(w.pools, pools) || w.trust != trustDomain || w.cluster != cluster || !reflect.DeepEqual(w.waypoints, waypoints)
	w.pools, w.trust, w.cluster, w.waypoints = pools, trustDomain, cluster, waypoints
	w.mu.Unlock()
	if len(pools) > 0 {
		w.start.Do(func() {
			go w.follow(ctx)
			go w.publish(ctx)
		})
	}
	if changed {
		w.kick()
	}
}

func (w *workloads) kick() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// publish sends the pods on a change, a burst of them at once.
func (w *workloads) publish(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		}
		if wait(ctx, 200*time.Millisecond); ctx.Err() != nil {
			return
		}
		w.mu.Lock()
		pools, synced, all := w.pools, w.synced, w.byAddress()
		w.mu.Unlock()
		if synced {
			w.send(pools, all)
		}
	}
}

// byAddress leaves out pods that ended, whose address may be another's by
// now, and those with their node's address. Callers hold w.mu.
func (w *workloads) byAddress() map[string]*distribv1.Workload {
	out := map[string]*distribv1.Workload{}
	for _, p := range w.pods {
		if p.Spec.HostNetwork || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		wl := p.workload(w.trust, w.cluster)
		wl.Waypoint = w.waypoints.of(p)
		for _, ip := range p.Status.PodIPs {
			if a, err := netip.ParseAddr(ip.IP); err == nil {
				out[a.Unmap().String()] = wl
			}
		}
	}
	return out
}

// follow lists the pods, then applies each change a watch reports.
func (w *workloads) follow(ctx context.Context) {
	fails := 0
	for ctx.Err() == nil {
		rv, err := w.list(ctx)
		for err == nil && ctx.Err() == nil {
			fails = 0
			rv, err = w.watch(ctx, rv)
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errGone) {
			continue
		}
		if fails++; fails == 3 {
			w.warn(err)
		}
		wait(ctx, min(time.Duration(fails)*time.Second, 30*time.Second))
	}
}

func (w *workloads) list(ctx context.Context) (string, error) {
	pods := map[string]*pod{}
	next := ""
	for {
		var l struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
				Continue        string `json:"continue"`
			} `json:"metadata"`
			Items []*pod `json:"items"`
		}
		path := fmt.Sprintf("%s?limit=%d", podsPath, podPage)
		if next != "" {
			path += "&continue=" + url.QueryEscape(next)
		}
		if err := w.c.get(ctx, path, &l); err != nil {
			return "", err
		}
		for _, p := range l.Items {
			pods[p.key()] = p
		}
		if next = l.Metadata.Continue; next != "" {
			continue
		}
		w.mu.Lock()
		w.pods, w.synced = pods, true
		w.mu.Unlock()
		w.kick()
		return l.Metadata.ResourceVersion, nil
	}
}

// watch applies changes after rv until the server ends the watch, and
// returns where to go on.
func (w *workloads) watch(ctx context.Context, rv string) (string, error) {
	path := podsPath + "?watch=1&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion=" + url.QueryEscape(rv)
	req, err := w.c.request(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return rv, err
	}
	resp, err := w.c.stream.Do(req)
	if err != nil {
		return rv, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return rv, apiError(http.MethodGet, podsPath, resp, raw)
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var ev struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return rv, nil
			}
			return rv, err
		}
		if ev.Type == "ERROR" {
			// Mostly 410: list again.
			return "", fmt.Errorf("watch %s: %w", podsPath, errGone)
		}
		var p pod
		if err := json.Unmarshal(ev.Object, &p); err != nil {
			return rv, err
		}
		rv = cmp.Or(p.Metadata.ResourceVersion, rv)
		if ev.Type == "BOOKMARK" {
			continue
		}
		w.mu.Lock()
		if ev.Type == "DELETED" {
			delete(w.pods, p.key())
		} else {
			w.pods[p.key()] = &p
		}
		w.mu.Unlock()
		w.kick()
	}
}
