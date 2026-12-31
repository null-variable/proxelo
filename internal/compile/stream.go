package compile

import (
	"fmt"
	"slices"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/model"
)

// Default log line of a stream session, nginx's usual stream log_format.
const streamLogFormat = `$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr" "$upstream_bytes_sent" "$upstream_bytes_received" "$upstream_connect_time"`

// streams compiles the L4 proxies. st carries the snapshot's shared zones,
// logs and indexes; its site fields are unused.
func (st *site) streams(items []*model.Stream, cert func(path, id string) (uint32, bool)) {
	for _, s := range items {
		base := fmt.Sprintf("streams[%s].spec", s.ID)
		sp := s.Spec
		udp := sp.Protocol == model.StreamUDP
		out := &snapshotv1.Stream{
			Id: s.ID, Address: sp.Address, Nodes: sp.Nodes, Udp: udp, ReusePort: sp.ReusePort, Backlog: sp.Backlog,
			SslPreread: sp.SSLPreread, ProxyProtocol: sp.ProxyProtocol, ProxyProtocolV2: sp.ProxyProtocolV2,
			ConnectTimeoutMs: millis(sp.ConnectTimeout), TimeoutMs: millis(sp.Timeout),
			NoNextUpstream: sp.NoNextUpstream, Tries: sp.Tries,
			NextUpstreamTimeoutMs: millis(sp.NextUpstreamTimeout), SocketKeepalive: sp.SocketKeepalive,
			UpstreamSocket:      socketBuffers(sp.Socket),
			Socket:              socketBuffers(sp.ListenSocket),
			AcceptProxyProtocol: sp.AcceptProxyProtocol, ProxyProtocolTimeoutMs: millis(sp.ProxyProtocolTimeout),
			RealIpFrom: sp.RealIPFrom, SoKeepalive: soKeepalive(sp.SoKeepalive), DualStack: sp.DualStack,
			FastOpen: sp.FastOpen, Deferred: sp.Deferred, Multipath: sp.Multipath,
			Alpn: sp.ALPN, RejectHandshake: sp.RejectHandshake,
		}
		if sp.Responses != nil {
			out.Responses = proto.Uint32(*sp.Responses)
		}
		out.Bind, out.UploadRate, out.DownloadRate = sp.Bind, sp.UploadRate, sp.DownloadRate
		out.BindTransparent = sp.BindTransparent
		out.Requests, out.HalfClose, out.Pass = sp.Requests, sp.HalfClose, sp.Pass
		if sp.Return != nil {
			out.ReturnText = proto.String(*sp.Return)
		}
		for _, set := range sp.Sets {
			if !slices.Contains(st.snap.Variables, set.Variable) {
				st.snap.Variables = append(st.snap.Variables, set.Variable)
			}
			out.Sets = append(out.Sets, &snapshotv1.RewriteSet{Name: set.Variable, Value: set.Value})
		}
		if t := sp.TLS; t != nil {
			out.Tls = listenerTLS(t)
			if t.DefaultCertificate == "" {
				// rejectHandshake: no certificate.
			} else if i, ok := cert(base+".tls.defaultCertificate", t.DefaultCertificate); ok {
				out.Tls.DefaultCertificate = proto.Uint32(i)
			}
		}
		for i, r := range sp.Routes {
			ui, ok := st.upstreams.resolve(st.c, fmt.Sprintf("%s.routes[%d].upstream", base, i), "upstream", r.Upstream)
			if !ok {
				continue
			}
			leastTimeIn(st.c, fmt.Sprintf("%s.routes[%d].upstream", base, i), st.upstreams.items[ui], true)
			dynamicIn(st.c, fmt.Sprintf("%s.routes[%d].upstream", base, i), st.upstreams.items[ui], r.Target)
			sr := &snapshotv1.StreamRoute{Upstream: ui, Target: r.Target, Destinations: r.Destinations, IstioMetrics: istioMetrics(r.IstioMetrics)}
			if d := r.DirectResponse; d != nil {
				// Not nil when empty.
				sr.DirectResponse = append([]byte{}, *d...)
			}
			for _, z := range r.Authorizations {
				sr.Authorizations = append(sr.Authorizations, &snapshotv1.Authorization{Deny: z.Deny, Allow: z.Allow})
			}
			for j, id := range r.Policies {
				at := fmt.Sprintf("%s.routes[%d].policies[%d]", base, i, j)
				pi, ok := st.policies.resolve(st.c, at, "policy", id)
				if !ok {
					continue
				}
				switch p := st.policies.items[pi]; p.Spec.Type {
				case model.PolicyWasm:
					if f := st.wasmFilter(p); f != nil {
						sr.Wasm = append(sr.Wasm, f)
					}
				case model.PolicyRateLimit:
					if zi, ok := st.rateZone(p); ok && !slices.Contains(sr.RateLimits, zi) {
						sr.RateLimits = append(sr.RateLimits, zi)
					}
				case model.PolicyBandwidth:
					b := p.Spec.Bandwidth
					if b == nil || b.Shared == "" {
						st.c.add(at, "bandwidth policy %q does not apply to stream routes without shared", id)
						continue
					}
					rate, _ := model.ParseSize(b.Rate)
					sr.SharedBandwidths = append(sr.SharedBandwidths, &snapshotv1.SharedBandwidth{
						Zone: st.bandwidthZone(p.ID, rate), Request: b.Shared != "response", Response: b.Shared != "request",
					})
				case model.PolicyConnLimit:
					if zi, ok := st.connZone(p); ok && !slices.Contains(sr.ConnLimits, zi) {
						sr.ConnLimits = append(sr.ConnLimits, zi)
					}
				case model.PolicyAuthorization:
					if z := p.Spec.Authorization; z != nil {
						sr.Authorizations = append(sr.Authorizations, &snapshotv1.Authorization{Deny: z.Deny, Allow: z.Allow})
					}
				case model.PolicyAccessLog:
					if li, ok := st.connectionLog(at, p); ok {
						sr.AccessLogs = append(sr.AccessLogs, li)
					}
				default:
					st.c.add(at, "%s policy %q does not apply to stream routes", p.Spec.Type, id)
				}
			}
			for _, h := range r.ServerNames {
				if kind, ok := hostKinds[h.Type]; ok {
					sr.ServerNames = append(sr.ServerNames, &snapshotv1.HostMatch{Kind: kind, Value: h.Value})
				}
			}
			if t := r.TLS; t != nil {
				sr.Tls = listenerTLS(t)
				if ci, ok := cert(fmt.Sprintf("%s.routes[%d].tls.defaultCertificate", base, i), t.DefaultCertificate); ok {
					sr.Tls.DefaultCertificate = proto.Uint32(ci)
				}
			}
			out.Routes = append(out.Routes, sr)
		}
		var log *model.AccessLogPolicy
		for i, id := range sp.Policies {
			at := fmt.Sprintf("%s.policies[%d]", base, i)
			pi, ok := st.policies.resolve(st.c, at, "policy", id)
			if !ok {
				continue
			}
			p := st.policies.items[pi]
			switch p.Spec.Type {
			case model.PolicyIPAccess:
				out.Rules = append(out.Rules, accessRules(p.Spec.IPAccess)...)
			case model.PolicyConnLimit:
				if zi, ok := st.connZone(p); ok && !slices.Contains(out.ConnLimits, zi) {
					out.ConnLimits = append(out.ConnLimits, zi)
				}
			case model.PolicyAccessLog:
				log = p.Spec.AccessLog
				if log != nil && log.Expr != "" {
					st.c.add(at, "accessLog policy %q: expr does not apply to streams", id)
				}
			default:
				st.c.add(at, "%s policy %q does not apply to streams", p.Spec.Type, id)
			}
		}
		if log != nil && (log.Enabled == nil || *log.Enabled) {
			l := *log
			if l.Format == "" || l.Format == "combined" {
				l.Format = streamLogFormat
			}
			out.AccessLog = proto.Uint32(st.accessLog(&l))
		}
		st.snap.Streams = append(st.snap.Streams, out)
	}
}

// connectionLog is the index of the access log of policy p, which has a line
// for each connection; false when it is off or cannot be one.
func (st *site) connectionLog(at string, p *model.Policy) (uint32, bool) {
	log := p.Spec.AccessLog
	if log == nil || log.Enabled != nil && !*log.Enabled {
		return 0, false
	}
	if log.Expr != "" {
		st.c.add(at, "accessLog policy %q: expr does not apply to connections", p.ID)
		return 0, false
	}
	l := *log
	if l.Format == "" || l.Format == "combined" {
		l.Format = streamLogFormat
	}
	return st.accessLog(&l), true
}

// accessRules converts nginx allow and deny rules.
func accessRules(ip *model.IPAccessPolicy) []*snapshotv1.AccessRule {
	if ip == nil {
		return nil
	}
	var out []*snapshotv1.AccessRule
	for _, r := range ip.Rules {
		cidr := r.From
		if cidr == "all" {
			cidr = ""
		}
		out = append(out, &snapshotv1.AccessRule{Allow: r.Action == "allow", Cidr: cidr})
	}
	return out
}

// soKeepalive compiles a validated soKeepalive.
func soKeepalive(v string) *snapshotv1.SoKeepalive {
	k, _ := model.ParseSoKeepalive(v)
	if k == nil {
		return nil
	}
	return &snapshotv1.SoKeepalive{On: k.On, IdleS: uint32(k.Idle.Seconds()), IntervalS: uint32(k.Interval.Seconds()), Count: k.Count}
}
