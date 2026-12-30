package kube

import (
	"fmt"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// What only internal requests may tell Envoy, and what only those that did
// not come from the edge may.
var (
	internalHeaders = []string{"X-Envoy-Retriable-Status-Codes", "X-Envoy-Retriable-Header-Names", "X-Envoy-Retry-On",
		"X-Envoy-Retry-Grpc-On", "X-Envoy-Max-Retries", "X-Envoy-Upstream-Alt-Stat-Name", "X-Envoy-Upstream-Rq-Timeout-Ms",
		"X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms", "X-Envoy-Upstream-Rq-Timeout-Alt-Response", "X-Envoy-Expected-Rq-Timeout-Ms",
		"X-Envoy-Force-Trace", "X-Envoy-Ip-Tags", "X-Envoy-Original-Url", "X-Envoy-Hedge-On-Per-Try-Timeout",
		"X-Envoy-Upstream-Stream-Duration-Ms"}
	edgeHeaders = []string{"X-Envoy-Decorator-Operation", "X-Envoy-Downstream-Service-Cluster", "X-Envoy-Downstream-Service-Node",
		"X-Envoy-Original-Path", "X-Envoy-Original-Host"}
)

// addresses reads which requests are internal and whether upstreams are told
// the name of the waypoint.
func (id *envoyIdentity) addresses(conf map[string]any) error {
	var c struct {
		UserAgent *bool `json:"add_user_agent"`
		Internal  *struct {
			CIDRs []map[string]any `json:"cidr_ranges"`
		} `json:"internal_address_config"`
	}
	internal, _ := conf["internal_address_config"].(map[string]any)
	// No client of a waypoint connects through a Unix socket.
	if err := only(internal, "unix_sockets", "cidr_ranges"); err != nil {
		return fmt.Errorf("internal_address_config: %w", err)
	}
	if err := decode(conf, &c); err != nil {
		return err
	}
	if u := c.UserAgent; u != nil {
		id.userAgent = *u
	}
	if c.Internal == nil {
		return nil
	}
	id.internalSet = true
	// Merging a list appends to it.
	var all []string
	if id.internal != "" {
		all = strings.Split(id.internal, ",")
	}
	for _, o := range c.Internal.CIDRs {
		p, err := envoyCIDR(o)
		if err != nil {
			return fmt.Errorf("internal_address_config: %w", err)
		}
		all = append(all, p)
	}
	id.internal = strings.Join(all, ",")
	return nil
}

// envoyInternal is what id changes in the headers of requests before any
// filter reads them.
func (b *builder) envoyInternal(id envoyIdentity) []model.HeaderOps {
	var out []model.HeaderOps
	if id.internalSet {
		yes := b.internalRequest(id)
		keep := func(v string) string {
			if yes == "" {
				return ""
			}
			return b.logLookup(yes, model.MapTable{Entries: []model.MapEntry{{Key: "1", Value: v}}})
		}
		names := internalHeaders
		if id.remote {
			names = append(names[:len(names):len(names)], edgeHeaders...)
		}
		// An empty value drops the header.
		set := map[string]string{"X-Envoy-Internal": keep("true")}
		for _, n := range names {
			set[n] = keep("${http_" + headerVariable(n) + "}")
		}
		out = append(out, model.HeaderOps{Set: set})
	}
	if g := b.gateway; id.userAgent && g != nil {
		name := infraName(g) + "." + g.Metadata.Namespace
		out = append(out, model.HeaderOps{Set: map[string]string{
			"X-Envoy-Downstream-Service-Cluster": name,
			"User-Agent": b.logLookup("${http_user_agent}", model.MapTable{
				Entries: []model.MapEntry{{Key: "", Value: name}}, Default: "${http_user_agent}"}),
		}})
	}
	return out
}

// internalRequest is "1" for the internal requests; empty when there can be
// none. As in Envoy, X-Forwarded-For must hold the client alone.
func (b *builder) internalRequest(id envoyIdentity) string {
	if id.internal == "" {
		return ""
	}
	networks := strings.Split(id.internal, ",")
	const connection, forwarded = "${proxy_protocol_addr}", "${http_x_forwarded_for}"
	switch {
	case id.remote:
		// The connection's address, when the header is not there yet.
		return b.within(b.logLookup(forwarded, model.MapTable{Entries: []model.MapEntry{{Key: "", Value: connection}}}), networks)
	case id.trusted != "":
		both := b.within(forwarded, networks) + b.within(connection, strings.Split(id.trusted, ","))
		return b.logLookup(both, model.MapTable{Entries: []model.MapEntry{{Key: "11", Value: "1"}}})
	case id.hops > 0 || id.detectHops > 0:
		return ""
	}
	return b.within(forwarded, networks)
}
