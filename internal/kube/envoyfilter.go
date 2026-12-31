package kube

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"

	"github.com/null-variable/proxelo/internal/model"
)

// envoyFiltersPath lists Istio's EnvoyFilters. There is no Envoy here: the
// patches that have an equivalent are converted, the others reported.
const envoyFiltersPath = "/apis/networking.istio.io/v1alpha3/envoyfilters"

const (
	hcmFilter          = "envoy.filters.network.http_connection_manager"
	tcpProxyFilter     = "envoy.filters.network.tcp_proxy"
	connLimitType      = "envoy.extensions.filters.network.connection_limit.v3.ConnectionLimit"
	connRateType       = "envoy.extensions.filters.network.local_ratelimit.v3.LocalRateLimit"
	connRBACType       = "envoy.extensions.filters.network.rbac.v3.RBAC"
	connBandwidthType  = "envoy.extensions.filters.network.tcp_bandwidth_limit.v3.TcpBandwidthLimit"
	listenerRateType   = "envoy.extensions.filters.listener.local_ratelimit.v3.LocalRateLimit"
	directResponseType = "envoy.extensions.filters.network.direct_response.v3.Config"
	routerFilter       = "envoy.filters.http.router"
	hcmType            = "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager"
	// waypointListener is the name istiod gives a waypoint's listener.
	waypointListener = "main_internal"
	localLimitType   = "envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit"
	globalLimitType  = "envoy.extensions.filters.http.ratelimit.v3.RateLimit"
	faultFilterType  = "envoy.extensions.filters.http.fault.v3.HTTPFault"
	luaFilterType    = "envoy.extensions.filters.http.lua.v3.Lua"
	luaFilter        = "envoy.filters.http.lua"
	extAuthzType     = "envoy.extensions.filters.http.ext_authz.v3.ExtAuthz"
	compressorType   = "envoy.extensions.filters.http.compressor.v3.Compressor"
	decompressorType = "envoy.extensions.filters.http.decompressor.v3.Decompressor"
	headerFilterType = "envoy.extensions.filters.http.header_mutation.v3.HeaderMutation"
	bandwidthType    = "envoy.extensions.filters.http.bandwidth_limit.v3.BandwidthLimit"
	adaptiveType     = "envoy.extensions.filters.http.adaptive_concurrency.v3.AdaptiveConcurrency"
	admissionType    = "envoy.extensions.filters.http.admission_control.v3.AdmissionControl"
	bodyLimitType    = "envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit"
	bufferFilterType = "envoy.extensions.filters.http.buffer.v3.Buffer"
	transcoderType   = "envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder"
	basicAuthType    = "envoy.extensions.filters.http.basic_auth.v3.BasicAuth"
	extProcType      = "envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor"
	extProcRouteType = "envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute"
	wasmFilterType   = "envoy.extensions.filters.http.wasm.v3.Wasm"
	jwtFilterType    = "envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication"
	rbacFilterType   = "envoy.extensions.filters.http.rbac.v3.RBAC"
	corsFilterType   = "envoy.extensions.filters.http.cors.v3.Cors"
	corsPolicyType   = "envoy.extensions.filters.http.cors.v3.CorsPolicy"
)

type envoyFilter struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRefs    []istioTargetRef `json:"targetRefs,omitempty"`
		Priority      int32            `json:"priority,omitempty"`
		ConfigPatches []envoyPatch     `json:"configPatches,omitempty"`
	} `json:"spec"`
}

type envoyPatch struct {
	ApplyTo string `json:"applyTo"`
	Match   struct {
		Context  string          `json:"context,omitempty"`
		Proxy    json.RawMessage `json:"proxy,omitempty"`
		Listener *struct {
			Name       string `json:"name,omitempty"`
			PortNumber uint32 `json:"portNumber,omitempty"`
			// The name of a listener filter.
			ListenerFilter string `json:"listenerFilter,omitempty"`
			FilterChain    *struct {
				Name                 string `json:"name,omitempty"`
				SNI                  string `json:"sni,omitempty"`
				TransportProtocol    string `json:"transportProtocol,omitempty"`
				ApplicationProtocols string `json:"applicationProtocols,omitempty"`
				DestinationPort      uint32 `json:"destinationPort,omitempty"`
				Filter               *struct {
					Name      string `json:"name,omitempty"`
					SubFilter *struct {
						Name string `json:"name,omitempty"`
					} `json:"subFilter,omitempty"`
				} `json:"filter,omitempty"`
			} `json:"filterChain,omitempty"`
		} `json:"listener,omitempty"`
		RouteConfiguration *struct {
			PortNumber uint32 `json:"portNumber,omitempty"`
			PortName   string `json:"portName,omitempty"`
			Gateway    string `json:"gateway,omitempty"`
			Name       string `json:"name,omitempty"`
			Vhost      *struct {
				Name       string `json:"name,omitempty"`
				DomainName string `json:"domainName,omitempty"`
				Route      *struct {
					Name   string `json:"name,omitempty"`
					Action string `json:"action,omitempty"`
				} `json:"route,omitempty"`
			} `json:"vhost,omitempty"`
		} `json:"routeConfiguration,omitempty"`
	} `json:"match"`
	Patch struct {
		Operation string         `json:"operation,omitempty"`
		Value     map[string]any `json:"value,omitempty"`
	} `json:"patch"`
}

// envoyResult is what the EnvoyFilters of one site come to.
type envoyResult struct {
	policies []string
	fault    *model.Fault
	// JSON for the methods of a gRPC port.
	transcoder *model.GrpcTranscoder
	// gRPC ports take gRPC-Web too.
	grpcWeb bool
	// gRPC ports answer HTTP/1.x clients without trailers.
	http1Bridge *model.GrpcHTTP1Bridge
	// The cookie that keeps a client on one endpoint.
	sticky     *model.Sticky
	stickyFrom *envoyFilter
	// The limit on requests in progress.
	adaptive     *model.AdaptiveConcurrency
	adaptiveFrom *envoyFilter
	// Request bodies at most, in bytes. Zero: no limit.
	maxBody uint64
	// How long connections of clients last.
	http model.HTTPSettings
	// How request heads are read; nil: as for every Service.
	head *model.RequestHead
	// Which requests keep their X-Forwarded-Client-Cert; nil: head says.
	keepCert certRule
	// Changes to the responses the proxy makes.
	replies *model.LocalReplies
	// The Proxy-Status header of failed requests.
	proxyStatus *model.ProxyStatus
	// Access logs besides that of the Telemetry resources, and the lines all
	// of them have.
	logs   []*model.AccessLogPolicy
	events envoyLogEvents
	// Changes to the tracing of the Telemetry resources.
	trace *envoyTrace
	// How long a request may stand still. Empty: any time.
	streamIdle string
	// How long a request of a route of its own may take. Empty: any time.
	streamMax string
}

func (b *builder) warnEnvoy(f *envoyFilter, msg string) {
	if f == nil {
		// Of the mesh's configuration, which has no status to tell it in.
		slog.Warn("mesh configuration", "problem", msg)
		return
	}
	key := f.Metadata.key()
	if !strings.Contains(b.efProblems[key], msg) {
		b.efProblems[key] = strings.Trim(b.efProblems[key]+"; "+msg, "; ")
	}
}

// envoyFiltersOf are the EnvoyFilters for svc, in the order istiod applies
// them: the lowest priority first, then those of the root namespace, then the
// oldest.
func (b *builder) envoyFiltersOf(g *gateway, svc service) []*envoyFilter {
	var fs []*envoyFilter
	for _, f := range sortedRoutes(b.w.envoyFilters, func(f *envoyFilter) objectMeta { return f.Metadata }) {
		// A waypoint takes only those with targetRefs.
		if len(f.Spec.TargetRefs) > 0 && b.targets(f.Metadata.Namespace, nil, f.Spec.TargetRefs, g, svc) {
			fs = append(fs, f)
		}
	}
	root := func(f *envoyFilter) int {
		if f.Metadata.Namespace == istioRootNamespace {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(fs, func(a, c *envoyFilter) int {
		return cmp.Or(cmp.Compare(a.Spec.Priority, c.Spec.Priority), cmp.Compare(root(a), root(c)))
	})
	return fs
}

// envoyFilters converts the EnvoyFilters for svc's site for port, in the
// order istiod applies them: the lowest priority first, then those of the
// root namespace, then the oldest.
func (b *builder) envoyFilters(g *gateway, svc service, port int32) envoyResult {
	fs := b.envoyFiltersOf(g, svc)
	var out envoyResult
	ident := b.meshIdentity(port)
	var identFrom *envoyFilter
	var headers model.HeadersPolicy
	// A route's local_ratelimit settings replace those of the filter, and
	// do nothing without it.
	type limit struct {
		from *envoyFilter
		conf map[string]any
	}
	var limits []limit
	var routeLimit *limit
	type script struct {
		from      *envoyFilter
		name      string
		code      string
		upstreams map[string]string
		// wasm is a plugin of the user's instead of a script.
		wasm *model.WasmPolicy
		// process is a service instead of the script.
		process *model.ExternalProcessorPolicy
		// guard refuses every request when the script cannot run.
		guard bool
	}
	var scripts []script
	var routeKeys, routeToMetadata, routeSetMetadata, routeJSONMetadata, routeSession, routeBandwidth, routeCustom, routeExtProc, routeTransform map[string]any
	tagged := false
	type bandwidth struct {
		from *envoyFilter
		pol  *model.BandwidthPolicy
	}
	var bandwidths []bandwidth
	var admission *model.AdmissionPolicy
	var admissionFrom *envoyFilter
	// The routes' metadata by the name of the filter it is for.
	metadata := map[string]map[string]any{}
	chain := envoyChain{{name: routerFilter}}
	var merges []envoyMerge
	clusters := map[string]envoyAdded{}
	var rates []envoyRate
	var global *model.GlobalRateLimitPolicy
	var globalFrom *envoyFilter
	var auth *model.ForwardAuthPolicy
	var authFrom *envoyFilter
	var basic *model.BasicAuthPolicy
	var basicFrom *envoyFilter
	var userHeader string
	type mutation struct {
		from *envoyFilter
		ops  model.HeadersPolicy
	}
	var before, after []mutation
	type rbac struct {
		from *envoyFilter
		pol  *model.AuthorizationPolicy
	}
	var rbacs []rbac
	var jwt *model.JWTPolicy
	var jwtFrom *envoyFilter
	// An ext_authz, basic_auth, jwt_authn or rbac filter that cannot run
	// refuses every request.
	authDeny := false
	var compress *model.CompressionPolicy
	var compressFrom *envoyFilter
	var decompress *model.DecompressionPolicy
	var decompressFrom *envoyFilter
	var cors *model.CORSPolicy
	var corsFrom *envoyFilter
	// The health_check filters that answer.
	var healths []map[string]any
	var healthFrom *envoyFilter
	for _, f := range fs {
		for i := range f.Spec.ConfigPatches {
			p := &f.Spec.ConfigPatches[i]
			if p.connections() {
				// envoyConnPolicies reads it.
				continue
			}
			on, err := p.matches(svc, port, true)
			if err != nil {
				b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: %v", i, err))
				continue
			}
			if !on {
				continue
			}
			value, _ := snakeKeys(p.Patch.Value).(map[string]any)
			warn := func(err error) {
				if err != nil {
					b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: %v", i, err))
				}
			}
			if p.ApplyTo == "CLUSTER" {
				name, addr, err := envoyCluster(value)
				warn(err)
				if err == nil {
					clusters[name] = addr
				}
				continue
			}
			if p.ApplyTo == "NETWORK_FILTER" {
				before := ident
				warn(b.envoyConnections(value, &out, &ident, func(msg string) {
					b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: http_connection_manager: %s", i, msg))
				}))
				if ident != before {
					identFrom = f
				}
				continue
			}
			if p.ApplyTo != "HTTP_FILTER" {
				if p.ApplyTo == "HTTP_ROUTE" && value["metadata"] != nil {
					// As written: its keys are the user's own.
					warn(envoyMetadata(p.Patch.Value["metadata"], metadata))
					delete(value, "metadata")
				}
				rs, err := envoyRates(value["rate_limits"])
				warn(err)
				rates = append(rates, rs...)
				if c, ok := value["typed_per_filter_config"].(map[string]any); ok {
					for name, v := range c {
						switch typ, conf := typedConfig(v); typ {
						case localLimitType:
							routeLimit = &limit{f, conf}
						case apiKeyRouteType:
							routeKeys = conf
						case toMetadataType:
							routeToMetadata = conf
						case setMetadataType:
							routeSetMetadata = conf
						case jsonMetadataType:
							routeJSONMetadata = conf
						case sessionRouteType:
							routeSession = conf
						case bandwidthType:
							routeBandwidth = conf
						case customResponseType:
							routeCustom = conf
						case extProcRouteType:
							routeExtProc = conf
						case transformType:
							routeTransform = conf
						case corsPolicyType:
							c, err := envoyCORS(conf)
							warn(err)
							if err == nil {
								cors, corsFrom = c, f
							}
						default:
							warn(fmt.Errorf("typed_per_filter_config of %s is not supported", name))
						}
					}
				}
				warn(b.envoyHeaders(value, &headers))
				continue
			}
			typ, conf := typedConfig(value["typed_config"])
			name, _ := value["name"].(string)
			e := envoyEntry{name: name, typ: typ, conf: conf, from: f, patch: i}
			if op := p.Patch.Operation; op == "MERGE" || op == "MERGE_AND_REPLACE_LIST" {
				merges = append(merges, envoyMerge{e, p.subFilter(), op != "MERGE"})
				continue
			}
			warn(chain.apply(p.Patch.Operation, p.subFilter(), e))
		}
	}
	// As in istiod, merges come after every other operation.
	for _, m := range merges {
		if err := chain.merge(m); err != nil {
			b.warnEnvoy(m.from, fmt.Sprintf("configPatches[%d]: %v", m.patch, err))
		}
	}
	for _, e := range chain {
		if e.from == nil {
			continue
		}
		var err error
		switch e.typ {
		case localLimitType:
			limits = append(limits, limit{e.from, e.conf})
		case globalLimitType:
			if global != nil {
				err = fmt.Errorf("a second ratelimit filter is not supported")
				break
			}
			if global, err = b.envoyGlobalLimit(e.conf, clusters, g.Metadata.Namespace); err == nil {
				globalFrom = e.from
			}
		case luaFilterType:
			var code string
			var names []string
			if code, names, err = envoyLua(e.conf); err == nil && code != "" {
				ups, problems := b.envoyUpstreams(names, clusters, g.Metadata.Namespace)
				for _, p := range problems {
					b.warnEnvoy(e.from, fmt.Sprintf("configPatches[%d]: lua: %s", e.patch, p))
				}
				scripts = append(scripts, script{from: e.from, name: e.name, code: code, upstreams: ups})
			}
		case csrfFilterType, apiKeyType, healthFilterType, toMetadataType,
			setMetadataType, jsonMetadataType, cdnLoopType, ipTaggingType, customResponseType, transformType:
			var code string
			guard := e.typ == csrfFilterType || e.typ == apiKeyType
			switch e.typ {
			case csrfFilterType:
				code, err = envoyCSRF(e.conf)
			case apiKeyType:
				code, err = envoyAPIKeys(e.conf, routeKeys)
			case toMetadataType:
				// A route's rules replace the filter's.
				conf := e.conf
				if routeToMetadata != nil {
					conf = routeToMetadata
				}
				code, err = envoyToMetadata(conf)
			case setMetadataType:
				code, err = envoySetMetadata(e.conf, routeSetMetadata)
			case jsonMetadataType:
				conf := e.conf
				if routeJSONMetadata != nil {
					conf = routeJSONMetadata
				}
				code, err = envoyJSONMetadata(conf)
			case customResponseType:
				var custom []model.LocalReplyMapper
				if code, err = envoyCustomResponse(e.conf, routeCustom); err == nil {
					custom, err = b.customReplies(e.conf, routeCustom)
				}
				if err != nil {
					code = ""
				} else if len(custom) > 0 {
					replies := model.LocalReplies{}
					if out.replies != nil {
						replies = *out.replies
					}
					// Responses pass the last filter first.
					replies.Custom = append(custom, replies.Custom...)
					out.replies = &replies
				}
			case transformType:
				// A route's settings replace the filter's.
				conf := e.conf
				if routeTransform != nil {
					conf = routeTransform
				}
				code, err = envoyTransform(conf)
			case cdnLoopType:
				code, err = envoyCDNLoop(e.conf)
			case ipTaggingType:
				code, err = envoyIPTagging(e.conf, !tagged)
				tagged = tagged || err == nil
			default:
				if code, err = envoyHealth(e.conf); code != "" {
					healths = append(healths, e.conf)
					healthFrom = e.from
				}
			}
			if code != "" {
				scripts = append(scripts, script{from: e.from, name: e.name, code: code, guard: guard})
			}
			authDeny = authDeny || err != nil && guard
		case wasmFilterType:
			w, open, problem := b.envoyWasm(e, clusters, g.Metadata.Namespace)
			if err = problem; w != nil {
				scripts = append(scripts, script{from: e.from, wasm: w})
			} else if !open {
				authDeny = true
			}
		case extProcType:
			var p *model.ExternalProcessorPolicy
			var conf map[string]any
			if conf, err = extProcOnRoute(e.conf, routeExtProc); err == nil && conf != nil {
				p, err = b.envoyExtProc(conf, clusters, g.Metadata.Namespace)
			}
			if p != nil {
				scripts = append(scripts, script{from: e.from, process: p})
			} else if err != nil && conf["failure_mode_allow"] != true {
				authDeny = true
			}
		case faultFilterType:
			var fault *model.Fault
			if fault, err = envoyFault(e.conf); err == nil && fault != nil {
				out.fault = fault
			}
		case extAuthzType:
			var a *model.ForwardAuthPolicy
			if auth != nil {
				err = fmt.Errorf("a second ext_authz filter is not supported")
			} else {
				a, err = b.envoyExtAuthz(e.conf, clusters, g.Metadata.Namespace)
			}
			if err == nil {
				auth, authFrom = a, e.from
			} else if open, _ := e.conf["failure_mode_allow"].(bool); !open {
				authDeny = true
			}
		case compressorType:
			var c *model.CompressionPolicy
			if c, err = envoyCompressor(e.conf, compress); err == nil {
				compress, compressFrom = c, e.from
			}
		case decompressorType:
			var d *model.Decoder
			if d, err = envoyDecompressor(e.conf); d != nil {
				if decompress == nil {
					decompress = &model.DecompressionPolicy{}
				}
				if slices.ContainsFunc(decompress.Decoders, func(o model.Decoder) bool { return o.Encoding == d.Encoding }) {
					err = fmt.Errorf("a second %s decompressor is not supported", d.Encoding)
				} else {
					decompress.Decoders, decompressFrom = append(decompress.Decoders, *d), e.from
				}
			}
		case headerFilterType:
			var req, resp []model.HeaderOps
			req, resp, err = b.envoyHeaderMutation(e.conf)
			for _, o := range req {
				before = append(before, mutation{e.from, model.HeadersPolicy{Request: o}})
			}
			// Responses pass the filters in reverse, after the router.
			var ms []mutation
			for _, o := range resp {
				ms = append(ms, mutation{e.from, model.HeadersPolicy{Response: o}})
			}
			after = append(ms, after...)
		case bandwidthType:
			// A route's settings replace the filter's.
			conf := e.conf
			if routeBandwidth != nil {
				conf = routeBandwidth
			}
			var bw *model.BandwidthPolicy
			if bw, err = envoyBandwidth(conf); bw != nil {
				bandwidths = append(bandwidths, bandwidth{e.from, bw})
			}
		case adaptiveType:
			if out.adaptive != nil {
				err = fmt.Errorf("a second adaptive_concurrency filter is not supported")
			} else if out.adaptive, err = envoyAdaptive(e.conf); err == nil {
				out.adaptiveFrom = e.from
			}
		case admissionType:
			var a *model.AdmissionPolicy
			if a, err = envoyAdmission(e.conf); a != nil {
				if admission != nil {
					err = fmt.Errorf("a second admission_control filter is not supported")
				} else {
					admission, admissionFrom = a, e.from
				}
			}
		case bufferFilterType, bodyLimitType:
			var n uint64
			if n, err = envoyBodyLimit(e.typ, e.conf); n != 0 && (out.maxBody == 0 || n < out.maxBody) {
				out.maxBody = n
			}
		case grpcWebType:
			if err = only(e.conf); err == nil {
				out.grpcWeb = true
			}
		case http1BridgeType:
			if out.http1Bridge != nil {
				err = fmt.Errorf("a second grpc_http1_bridge filter is not supported")
			} else {
				out.http1Bridge, err = envoyHTTP1Bridge(e.conf)
			}
		case sessionType:
			if out.stickyFrom != nil {
				err = fmt.Errorf("a second stateful_session filter is not supported")
			} else if out.sticky, err = envoySession(e.conf, routeSession); err == nil {
				out.stickyFrom = e.from
			}
		case transcoderType:
			if out.transcoder != nil {
				err = fmt.Errorf("a second grpc_json_transcoder filter is not supported")
			} else {
				out.transcoder, err = envoyTranscoder(e.conf)
			}
		case basicAuthType:
			if basic != nil {
				err = fmt.Errorf("a second basic_auth filter is not supported")
			} else {
				basic, userHeader, err = envoyBasicAuth(e.conf, svc.Metadata.Name+"."+svc.Metadata.Namespace)
				basicFrom = e.from
			}
			authDeny = authDeny || err != nil
		case jwtFilterType:
			var j *model.JWTPolicy
			var preflight bool
			switch {
			case jwt != nil:
				err = fmt.Errorf("a second jwt_authn filter is not supported")
			case b.authentication(g, svc) != nil:
				err = fmt.Errorf("jwt_authn next to a RequestAuthentication is not supported")
			default:
				j, preflight, err = envoyJWT(e.conf)
			}
			if err == nil && j != nil {
				jwt, jwtFrom = j, e.from
				if preflight {
					rbacs = append(rbacs, rbac{e.from, &model.AuthorizationPolicy{Deny: []string{preflightExpr}}})
				}
			}
			authDeny = authDeny || err != nil
		case rbacFilterType:
			var z *model.AuthorizationPolicy
			if z, err = envoyRBAC(e.conf); err == nil && z != nil {
				rbacs = append(rbacs, rbac{e.from, z})
			}
			authDeny = authDeny || err != nil
		case corsFilterType:
			// istiod's chain has it already; routes hold the settings.
		default:
			err = fmt.Errorf("HTTP filter %s is not supported", cmp.Or(e.typ, e.name))
		}
		if err != nil {
			b.warnEnvoy(e.from, fmt.Sprintf("configPatches[%d]: %v", e.patch, err))
		}
	}

	key := fmt.Sprintf("%s:%d", svc.Metadata.key(), port)
	name := strings.ReplaceAll(key, "/", "-")
	add := func(kind string, spec model.PolicySpec) error {
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-envoy-"+kind+"-"+name, "policy/envoy-"+kind+"/"+g.Metadata.key()+"/"+key), Spec: spec}
		if es := model.Validate(pol); len(es) > 0 {
			return es.Err()
		}
		b.policies[pol.ID] = pol
		out.policies = append(out.policies, pol.ID)
		return nil
	}
	for i, l := range limits {
		if routeLimit != nil {
			l = *routeLimit
		}
		rs, err := b.envoyRateLimits(l.conf, rates)
		for j, r := range rs {
			if err == nil {
				err = add(fmt.Sprintf("limit%d-%d", i, j), model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: r})
			}
		}
		if err != nil {
			b.warnEnvoy(l.from, "local_ratelimit: "+err.Error())
		}
	}
	for i, l := range bandwidths {
		if err := add("bandwidth"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: l.pol}); err != nil {
			b.warnEnvoy(l.from, "bandwidth_limit: "+err.Error())
		}
	}
	if admission != nil {
		if err := add("admission", model.PolicySpec{Type: model.PolicyAdmission, Admission: admission}); err != nil {
			b.warnEnvoy(admissionFrom, "admission_control: "+err.Error())
		}
	}
	// Without rate_limits the filter has nothing to ask about.
	if global != nil && len(rates) > 0 {
		for _, r := range rates {
			global.Descriptors = append(global.Descriptors, r)
		}
		if err := add("ratelimit", model.PolicySpec{Type: model.PolicyGlobalRateLimit, GlobalRateLimit: global}); err != nil {
			b.warnEnvoy(globalFrom, "ratelimit: "+err.Error())
		}
	}
	if auth != nil {
		if err := add("ext-authz", model.PolicySpec{Type: model.PolicyForwardAuth, ForwardAuth: auth}); err != nil {
			b.warnEnvoy(authFrom, "ext_authz: "+err.Error())
			authDeny = authDeny || !auth.FailureModeAllow
		}
	}
	if basic != nil {
		if err := add("basic-auth", model.PolicySpec{Type: model.PolicyBasicAuth, BasicAuth: basic}); err != nil {
			b.warnEnvoy(basicFrom, "basic_auth: "+err.Error())
			authDeny = true
		} else if userHeader != "" {
			h := &model.HeadersPolicy{Request: model.HeaderOps{Set: map[string]string{userHeader: "$remote_user"}}}
			if err := add("basic-auth-user", model.PolicySpec{Type: model.PolicyHeaders, Headers: h}); err != nil {
				b.warnEnvoy(basicFrom, "basic_auth: forward_username_header: "+err.Error())
			}
		}
	}
	if jwt != nil {
		if err := add("jwt", model.PolicySpec{Type: model.PolicyJWT, JWT: jwt}); err != nil {
			b.warnEnvoy(jwtFrom, "jwt_authn: "+err.Error())
			authDeny = true
		}
	}
	for i, r := range rbacs {
		if err := add("rbac"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyAuthorization, Authorization: r.pol}); err != nil {
			b.warnEnvoy(r.from, "rbac: "+err.Error())
			authDeny = true
		}
	}

	if compress != nil {
		if err := add("compressor", model.PolicySpec{Type: model.PolicyCompression, Compression: compress}); err != nil {
			b.warnEnvoy(compressFrom, "compressor: "+err.Error())
		}
	}
	if decompress != nil {
		if err := add("decompressor", model.PolicySpec{Type: model.PolicyDecompression, Decompression: decompress}); err != nil {
			b.warnEnvoy(decompressFrom, "decompressor: "+err.Error())
		}
	}
	if cors != nil {
		if err := add("cors", model.PolicySpec{Type: model.PolicyCORS, CORS: cors}); err != nil {
			b.warnEnvoy(corsFrom, "cors: "+err.Error())
		}
	}
	for i, s := range scripts {
		if s.process != nil {
			if err := add("ext-proc"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyExternalProcessor, ExternalProcessor: s.process}); err != nil {
				b.warnEnvoy(s.from, "ext_proc: "+err.Error())
				authDeny = authDeny || !s.process.FailOpen
			}
			continue
		}
		if s.wasm != nil {
			if err := add("wasm"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyWasm, Wasm: s.wasm}); err != nil {
				b.warnEnvoy(s.from, "wasm: "+err.Error())
				authDeny = authDeny || !s.wasm.FailOpen
			}
			continue
		}
		sha, err := b.luaModule()
		if err == nil {
			w := luaPolicy(sha, s.code, s.upstreams)
			m, ok := metadata[s.name]
			if !ok {
				m = metadata[luaFilter]
			}
			if len(m) > 0 {
				// Always valid: it was read from JSON.
				conf, _ := json.Marshal(m)
				w.VMConfiguration = string(conf)
			}
			err = add("lua"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyWasm, Wasm: w})
		}
		if err != nil {
			b.warnEnvoy(s.from, "lua: "+err.Error())
			authDeny = authDeny || s.guard
		}
	}
	if authDeny {
		// Always valid.
		_ = add("ext-authz-deny", model.PolicySpec{Type: model.PolicyAuthorization, Authorization: &model.AuthorizationPolicy{Deny: []string{"true"}}})
	}
	mutate := func(kind string, ms []mutation) {
		for i, m := range ms {
			if err := add(kind+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyHeaders, Headers: &m.ops}); err != nil {
				b.warnEnvoy(m.from, "header_mutation: "+err.Error())
			}
		}
	}
	mutate("mutate-request", before)
	if h := headers; len(h.Request.Set)+len(h.Request.Add)+len(h.Request.Remove)+len(h.Response.Set)+len(h.Response.Add)+len(h.Response.Remove) > 0 {
		if err := add("headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: &h}); err != nil {
			for _, f := range fs {
				b.warnEnvoy(f, "headers: "+err.Error())
			}
		}
	}
	mutate("mutate-response", after)
	if c := ident.client(); !reflect.DeepEqual(c, envoyIdentity{}.client()) {
		if err := add("client", model.PolicySpec{Type: model.PolicyRealIP, RealIP: c}); err != nil {
			b.warnEnvoy(identFrom, "http_connection_manager: "+err.Error())
		}
	}
	if err := out.setHealthChecked(healths); err != nil {
		b.warnEnvoy(healthFrom, err.Error())
	}
	if s := out.proxyStatus; s != nil && s.Name == "" {
		// The server_name, which Istio sets when nobody else does.
		s.Name = cmp.Or(ident.server, "istio-envoy")
		if err := s.Check(); err != nil {
			b.warnEnvoy(identFrom, "http_connection_manager: proxy_status_config: "+err.Error())
			out.proxyStatus = nil
		}
	}
	if ops := b.envoyInternal(ident); len(ops) > 0 {
		out.head = cmp.Or(out.head, b.meshHead(b.gateway))
		out.head.EarlyHeaders = append(out.head.EarlyHeaders, ops...)
	}
	// Envoy sets them last, whatever the filters did.
	if h, err := b.envoyIdentity(ident); err != nil {
		b.warnEnvoy(identFrom, "http_connection_manager: "+err.Error())
	} else if h != nil {
		if err := add("server", model.PolicySpec{Type: model.PolicyHeaders, Headers: h}); err != nil {
			b.warnEnvoy(identFrom, "http_connection_manager: "+err.Error())
		}
	}
	return out
}

// inserts reports whether p puts a network filter before those there.
func (p *envoyPatch) inserts() bool {
	op := p.Patch.Operation
	return p.ApplyTo == "NETWORK_FILTER" && (op == "INSERT_FIRST" || op == "INSERT_BEFORE")
}

// connections reports whether p is about connections, not requests.
func (p *envoyPatch) connections() bool {
	return p.inserts() || p.ApplyTo == "LISTENER" || p.ApplyTo == "LISTENER_FILTER" || p.ApplyTo == "FILTER_CHAIN"
}

// envoyConn is what network filters make of the connections to a port.
type envoyConn struct {
	policies []string
	// Sent to a client instead of relaying it.
	answer *string
}

// envoyConnPolicies are the network filters put before the connections to a
// port of svc. As in Envoy each port counts its own. An rbac filter that
// cannot be converted refuses every connection.
func (b *builder) envoyConnPolicies(g *gateway, svc service, port int32, http bool) envoyConn {
	var out envoyConn
	for _, f := range b.envoyFiltersOf(g, svc) {
		for i := range f.Spec.ConfigPatches {
			p := &f.Spec.ConfigPatches[i]
			if !p.connections() {
				continue
			}
			on, err := p.matches(svc, port, http)
			var c envoyNetwork
			if err == nil && on {
				value, _ := snakeKeys(p.Patch.Value).(map[string]any)
				switch p.ApplyTo {
				case "LISTENER":
					c, err = b.envoyListener(value, func(msg string) {
						b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: listener: access_log: %s", i, msg))
					})
					if _, ok := value["access_log"]; ok && err == nil && p.Patch.Operation == "MERGE_AND_REPLACE_LIST" {
						out.policies = slices.DeleteFunc(out.policies, func(id string) bool {
							return b.policies[id].Spec.Type == model.PolicyAccessLog
						})
					}
				case "LISTENER_FILTER":
					c, err = envoyListenerFilter(value)
					// One bucket for the connections to every port.
					c.share = fmt.Sprintf("\x00listener/%s/%s/%d", f.Metadata.Namespace, f.Metadata.Name, i)
				case "FILTER_CHAIN":
					err = envoyFilterChain(value)
				default:
					c, err = envoyNetworkFilter(value, http)
				}
			}
			if err != nil {
				b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: %v", i, err))
			}
			if c.answer != nil {
				// The first in the chain answers, which is the last inserted.
				out.answer = c.answer
			}
			var ids []string
			for j, spec := range c.specs {
				key := fmt.Sprintf("%s/%s/%d/%s:%d", f.Metadata.Namespace, f.Metadata.Name, i, svc.Metadata.key(), port)
				name := fmt.Sprintf("mesh-connections-%s-%s-%d-%s-%d", svc.Metadata.Namespace, svc.Metadata.Name, port, f.Metadata.Name, i)
				if port == 0 && http {
					// A pod's address may be both, on any port.
					key += "/http"
				}
				if j > 0 {
					key, name = fmt.Sprintf("%s/%d", key, j), fmt.Sprintf("%s-%d", name, j)
				}
				if c.share != "" {
					// One policy is one bucket.
					key = fmt.Sprintf("shared/%s/%s/%d", c.share, spec.RateLimit.Rate, spec.RateLimit.Burst)
					name = fmt.Sprintf("mesh-connections-shared-%x", sha256.Sum256([]byte(key)))[:40]
				}
				pol := &model.Policy{Meta: meta(model.PolicyKind, name, "policy/connections/"+key), Spec: spec}
				b.policies[pol.ID] = pol
				ids = append(ids, pol.ID)
			}
			// Each goes before those already there.
			out.policies = append(ids, out.policies...)
		}
	}
	return out
}

// envoyListener is what a patch merges into a waypoint's listener: its access
// logs. None of the other fields it lets pass has anything to change here.
func (b *builder) envoyListener(value map[string]any, warn func(string)) (envoyNetwork, error) {
	var out envoyNetwork
	// The listener is an internal one, without a socket of its own.
	for _, field := range []string{"address", "additional_addresses", "socket_options", "enable_reuse_port",
		"tcp_backlog_size", "tcp_fast_open_queue_length"} {
		if _, ok := value[field]; ok {
			return out, fmt.Errorf("listener: Envoy refuses %s on a waypoint's listener too", field)
		}
	}
	if err := only(value, "name", "stat_prefix", "stats_matcher", "metadata", "traffic_direction",
		"per_connection_buffer_limit_bytes", "max_connections_to_accept_per_socket_event",
		"ignore_global_conn_limit", "bypass_overload_manager", "access_log"); err != nil {
		return out, fmt.Errorf("listener: %w", err)
	}
	if name, ok := value["name"]; ok && name != waypointListener {
		return out, fmt.Errorf("listener: another name is not supported")
	}
	list, _ := value["access_log"].([]any)
	var logs []model.PolicySpec
	for i, v := range list {
		m, _ := v.(map[string]any)
		if _, ok := m["filter"]; ok {
			return out, fmt.Errorf("listener: access_log[%d]: filter is not supported", i)
		}
		l, err := b.envoyAccessLog(m, warn)
		if err != nil {
			return out, fmt.Errorf("listener: access_log[%d]: %w", i, err)
		}
		// Nothing has replaced a connection's client by one of X-Forwarded-For.
		l.Format = strings.NewReplacer("${remote_addr}", "${proxy_protocol_addr}", "${remote_port}", "${proxy_protocol_port}").Replace(l.Format)
		logs = append(logs, model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: l})
	}
	out.specs = logs
	return out, nil
}

// envoyListenerFilter converts a filter added to a waypoint's listener.
func envoyListenerFilter(value map[string]any) (envoyNetwork, error) {
	var out envoyNetwork
	if err := only(value, "name", "typed_config"); err != nil {
		return out, fmt.Errorf("listener filter: %w", err)
	}
	typ, conf := typedConfig(value["typed_config"])
	if typ != listenerRateType {
		return out, fmt.Errorf("listener filter %q is not supported", typ)
	}
	if err := only(conf, "stat_prefix", "token_bucket", "runtime_enabled"); err != nil {
		return out, fmt.Errorf("listener filter local_ratelimit: %w", err)
	}
	r, _, err := envoyConnRate(conf)
	if err != nil {
		return out, fmt.Errorf("listener filter local_ratelimit: %w", err)
	}
	if r != nil {
		out.specs = []model.PolicySpec{{Type: model.PolicyRateLimit, RateLimit: r}}
	}
	return out, nil
}

// envoyFilterChain checks what a patch merges into the filter chain of a port.
// Neither of the fields it lets pass has anything to change here.
func envoyFilterChain(value map[string]any) error {
	if err := only(value, "metadata", "transport_socket_connect_timeout"); err != nil {
		return fmt.Errorf("filter chain: %w", err)
	}
	return nil
}

// envoyNetwork is a converted network filter; without any of it, one that
// does nothing.
type envoyNetwork struct {
	specs []model.PolicySpec
	// The share_key of a local_ratelimit.
	share  string
	answer *string
}

// envoyNetworkFilter converts a network filter before connections that are
// HTTP or relayed as they are. An rbac filter has a policy next to its error.
func envoyNetworkFilter(value map[string]any, http bool) (envoyNetwork, error) {
	var out envoyNetwork
	switch typ, conf := typedConfig(value["typed_config"]); typ {
	case connLimitType:
		c, err := envoyConnLimit(conf)
		if c != nil {
			out.specs = []model.PolicySpec{{Type: model.PolicyConnLimit, ConnLimit: c}}
		}
		return out, err
	case connRateType:
		r, share, err := envoyConnRate(conf)
		if err != nil {
			return out, fmt.Errorf("local_ratelimit: %w", err)
		}
		if r != nil {
			out.specs, out.share = []model.PolicySpec{{Type: model.PolicyRateLimit, RateLimit: r}}, share
		}
		return out, nil
	case connRBACType:
		z, err := envoyConnRBAC(conf)
		if err != nil {
			z = &model.AuthorizationPolicy{Deny: []string{"true"}}
		}
		if z != nil {
			out.specs = []model.PolicySpec{{Type: model.PolicyAuthorization, Authorization: z}}
		}
		return out, err
	case connBandwidthType:
		if http {
			return out, fmt.Errorf("tcp_bandwidth_limit is not supported on an HTTP port; the HTTP filter bandwidth_limit is")
		}
		var err error
		if out.specs, err = envoyConnBandwidth(conf); err != nil {
			return out, fmt.Errorf("tcp_bandwidth_limit: %w", err)
		}
		return out, nil
	case directResponseType:
		if http {
			return out, fmt.Errorf("direct_response is not supported on an HTTP port")
		}
		var err error
		if out.answer, err = envoyDirectResponse(conf); err != nil {
			return out, fmt.Errorf("direct_response: %w", err)
		}
		return out, nil
	default:
		return out, fmt.Errorf("network filter %q is not supported", typ)
	}
}

// envoyConnBandwidth are the rates a tcp_bandwidth_limit filter has the
// connections share, one for each way.
func envoyConnBandwidth(conf map[string]any) ([]model.PolicySpec, error) {
	if err := only(conf, "stat_prefix", "read_limit_kbps", "write_limit_kbps", "fill_interval", "runtime_enabled"); err != nil {
		return nil, err
	}
	var c struct {
		// 64-bit numbers, which JSON may quote.
		Read    json.Number `json:"read_limit_kbps"`
		Write   json.Number `json:"write_limit_kbps"`
		Enabled struct {
			Default *bool `json:"default_value"`
		} `json:"runtime_enabled"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	var out []model.PolicySpec
	for _, l := range []struct {
		field, shared string
		kbps          json.Number
	}{{"read_limit_kbps", "request", c.Read}, {"write_limit_kbps", "response", c.Write}} {
		if l.kbps == "" {
			continue
		}
		n, err := strconv.ParseUint(l.kbps.String(), 10, 40)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%s %s is not supported", l.field, l.kbps)
		}
		out = append(out, model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: fmt.Sprintf("%dk", n), Shared: l.shared}})
	}
	if on := c.Enabled.Default; on != nil && !*on {
		return nil, nil
	}
	return out, nil
}

// envoyDirectResponse is what a direct_response filter sends.
func envoyDirectResponse(conf map[string]any) (*string, error) {
	if err := only(conf, "response"); err != nil {
		return nil, err
	}
	resp, _ := conf["response"].(map[string]any)
	if err := only(resp, "inline_string", "inline_bytes"); err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	var c struct {
		String string `json:"inline_string"`
		Bytes  []byte `json:"inline_bytes"`
	}
	if err := decode(resp, &c); err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	out := cmp.Or(c.String, string(c.Bytes))
	if !utf8.ValidString(out) {
		return nil, fmt.Errorf("response: inline_bytes is only supported with UTF-8 text")
	}
	return &out, nil
}

// envoyConnRate is the bucket of a network local_ratelimit filter, from which
// each connection takes a token, and its share_key. Nil when it is off.
func envoyConnRate(conf map[string]any) (*model.RateLimitPolicy, string, error) {
	if err := only(conf, "stat_prefix", "token_bucket", "runtime_enabled", "share_key"); err != nil {
		return nil, "", err
	}
	var c struct {
		Enabled struct {
			Default *bool `json:"default_value"`
		} `json:"runtime_enabled"`
		Share string `json:"share_key"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, "", err
	}
	if conf["token_bucket"] == nil {
		return nil, "", fmt.Errorf("token_bucket is missing")
	}
	always := map[string]any{"default_value": map[string]any{"numerator": 100}}
	r, err := envoyRateLimit(map[string]any{"token_bucket": conf["token_bucket"], "filter_enabled": always, "filter_enforced": always})
	if on := c.Enabled.Default; err != nil || on != nil && !*on {
		return nil, "", err
	}
	return r, c.Share, nil
}

// envoyConnLimit is the limit of a connection_limit filter, nil when it is
// off.
func envoyConnLimit(conf map[string]any) (*model.ConnLimitPolicy, error) {
	fail := func(err error) (*model.ConnLimitPolicy, error) {
		return nil, fmt.Errorf("connection_limit: %w", err)
	}
	if err := only(conf, "stat_prefix", "max_connections", "delay", "runtime_enabled"); err != nil {
		return fail(err)
	}
	var c struct {
		// A 64-bit number, which JSON may quote.
		Max     json.Number `json:"max_connections"`
		Delay   string      `json:"delay"`
		Enabled struct {
			Default *bool `json:"default_value"`
		} `json:"runtime_enabled"`
	}
	if err := decode(conf, &c); err != nil {
		return fail(err)
	}
	most, err := strconv.ParseUint(c.Max.String(), 10, 64)
	if err != nil || most == 0 {
		return fail(fmt.Errorf("max_connections must be at least 1"))
	}
	out := &model.ConnLimitPolicy{Key: "connections", Max: uint32(min(most, math.MaxUint32))}
	if c.Delay != "" {
		d, err := time.ParseDuration(c.Delay)
		if err != nil || d < 0 || d > math.MaxUint32*time.Millisecond {
			return fail(fmt.Errorf("delay %q is not supported", c.Delay))
		}
		if d >= time.Millisecond {
			out.Delay = d.String()
		}
	}
	if on := c.Enabled.Default; on != nil && !*on {
		return nil, nil
	}
	return out, nil
}

// errListenerPort is of a match that istiod finds no listener for either.
var errListenerPort = errors.New("a match by portNumber does nothing on a waypoint, as in Istio: its listener has no port")

// matches reports whether p applies to a waypoint's traffic to port, which is
// HTTP or relayed as it is. An error says what of p has no equivalent.
func (p *envoyPatch) matches(svc service, port int32, http bool) (bool, error) {
	protocol, last := "tcp", tcpProxyFilter
	if http {
		protocol, last = "http", hcmFilter
	}
	m := &p.Match
	if p.ApplyTo == "CLUSTER" {
		if m.Context == "GATEWAY" {
			return false, nil
		}
		if p.Patch.Operation != "ADD" {
			return false, fmt.Errorf("operation %s of CLUSTER does nothing on a waypoint, as in Istio", p.Patch.Operation)
		}
		return true, nil
	}
	// A waypoint is patched as an inbound sidecar.
	switch m.Context {
	case "", "ANY", "SIDECAR_INBOUND":
	default:
		return false, nil
	}
	if len(m.Proxy) > 0 && string(m.Proxy) != "null" && string(m.Proxy) != "{}" {
		return false, fmt.Errorf("match.proxy is not supported")
	}
	op := p.Patch.Operation
	switch p.ApplyTo {
	case "LISTENER":
		// As in istiod, the rest of the match does not count.
		if l := m.Listener; l != nil {
			if l.Name != "" && l.Name != waypointListener {
				return false, nil
			}
			if l.PortNumber != 0 {
				return false, errListenerPort
			}
		}
		if op != "MERGE" && op != "MERGE_AND_REPLACE_LIST" {
			return false, fmt.Errorf("operation %s of LISTENER is not supported", op)
		}
		return true, nil
	case "LISTENER_FILTER":
		at := ""
		if l := m.Listener; l != nil {
			if l.Name != "" && l.Name != waypointListener {
				return false, nil
			}
			if l.PortNumber != 0 {
				return false, errListenerPort
			}
			at = l.ListenerFilter
		}
		switch op {
		case "ADD", "INSERT_FIRST":
			return true, nil
		case "INSERT_BEFORE", "INSERT_AFTER":
			// Next to one that is not there istiod inserts nothing.
			switch at {
			case "", "envoy.filters.listener.original_dst", "envoy.filters.listener.http_inspector":
				return true, nil
			case "envoy.filters.listener.tls_inspector":
				return false, fmt.Errorf("a listenerFilter match of the TLS inspector is not supported")
			}
			return false, nil
		}
		return false, fmt.Errorf("operation %s of LISTENER_FILTER is not supported", op)
	case "HTTP_FILTER", "NETWORK_FILTER", "FILTER_CHAIN":
		if p.ApplyTo != "HTTP_FILTER" && !p.inserts() && op != "MERGE" && op != "MERGE_AND_REPLACE_LIST" {
			return false, fmt.Errorf("operation %s of %s is not supported", op, p.ApplyTo)
		}
		if l := m.Listener; l != nil {
			if l.Name != "" && l.Name != waypointListener {
				return false, nil
			}
			if l.PortNumber != 0 {
				return false, errListenerPort
			}
			if c := l.FilterChain; c != nil {
				if c.SNI != "" || c.TransportProtocol != "" || c.ApplicationProtocols != "" || c.DestinationPort != 0 {
					return false, fmt.Errorf("a filterChain match is only supported by name and filter")
				}
				if c.Name != "" && c.Name != fmt.Sprintf("inbound-vip|%d|%s|%s", port, protocol, svc.hostname()) {
					return false, nil
				}
				// istiod does not look at the filter for a patch of the chain.
				if p.ApplyTo != "FILTER_CHAIN" && c.Filter != nil && c.Filter.Name != "" && c.Filter.Name != last {
					return false, nil
				}
			}
		}
		return true, nil
	case "ROUTE_CONFIGURATION", "VIRTUAL_HOST", "HTTP_ROUTE":
		if op != "MERGE" {
			return false, fmt.Errorf("operation %s of %s is not supported", op, p.ApplyTo)
		}
		r := m.RouteConfiguration
		if r == nil {
			return true, nil
		}
		if r.PortNumber != 0 || r.PortName != "" || r.Gateway != "" || r.Name != "" {
			return false, fmt.Errorf("a routeConfiguration match is only supported by vhost name")
		}
		if v := r.Vhost; v != nil {
			if v.DomainName != "" || v.Route != nil && (v.Route.Name != "" || v.Route.Action != "" && v.Route.Action != "ANY") {
				return false, fmt.Errorf("a routeConfiguration match is only supported by vhost name")
			}
			return v.Name == "" || v.Name == fmt.Sprintf("inbound|http|%d", port), nil
		}
		return true, nil
	}
	return false, fmt.Errorf("applyTo %s is not supported", p.ApplyTo)
}

// longestTimeout is the longest the proxy counts, about 49 days.
const longestTimeout = math.MaxUint32 * time.Millisecond

// envoyConnections reads what a patch of the HTTP connection manager says of
// the connections of clients into out, and of its own name into id. What
// access logs and spans cannot tell goes to warn.
func (b *builder) envoyConnections(value map[string]any, out *envoyResult, id *envoyIdentity, warn func(string)) error {
	h := &out.http
	typ, conf := typedConfig(value["typed_config"])
	if typ != hcmType {
		return fmt.Errorf("network filter %q is not supported", typ)
	}
	if _, ok := conf["typed_header_validation_config"]; ok {
		// Envoy as it is released refuses the listener too.
		return fmt.Errorf("http_connection_manager: typed_header_validation_config is not supported: Envoy needs a build with header validators for it")
	}
	common, _ := conf["common_http_protocol_options"].(map[string]any)
	// Without a use here: http3_protocol_options, as no waypoint listens on
	// QUIC, and the two that Envoy has not implemented itself,
	// represent_ipv4_remote_address_as_ipv4_mapped_ipv6 and
	// path_normalization_options. add_proxy_protocol_connection_state is for
	// PROXY protocol headers to upstreams, which a waypoint sends none of.
	if err := cmp.Or(
		only(conf, "http3_protocol_options", "represent_ipv4_remote_address_as_ipv4_mapped_ipv6",
			"path_normalization_options", "drain_timeout", "drain_timeout_jitter", "stream_flush_timeout", "add_user_agent", "internal_address_config",
			"add_proxy_protocol_connection_state", "server_name", "server_header_transformation", "via", "max_request_headers_kb", "stream_idle_timeout",
			"request_headers_timeout", "normalize_path", "merge_slashes", "path_with_escaped_slashes_action",
			"generate_request_id", "preserve_external_request_id", "always_set_request_id_in_response",
			"strip_matching_host_port", "strip_any_host_port", "strip_trailing_host_dot", "request_timeout", "append_x_forwarded_port",
			"use_remote_address", "xff_num_trusted_hops", "skip_xff_append", "original_ip_detection_extensions",
			"common_http_protocol_options", "stat_prefix", "local_reply_config", "proxy_status_config",
			"forward_client_cert_details", "scheme_header_transformation", "early_header_mutation_extensions",
			"http_protocol_options", "upgrade_configs", "delayed_close_timeout", "codec_type", "set_current_client_cert_details",
			"stream_error_on_invalid_http_message", "proxy_100_continue", "http1_safe_max_connection_duration",
			"append_local_overload", "record_route_resolution_stats", "http2_protocol_options",
			"forward_proto_config", "request_id_extension", "access_log", "access_log_options",
			"access_log_flush_interval", "flush_access_log_on_new_request", "tracing", "forward_client_cert_matcher"),
		only(common, "idle_timeout", "max_connection_duration", "max_requests_per_connection", "max_stream_duration",
			"max_headers_count", "headers_with_underscores_action"),
	); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	var c struct {
		Server         string  `json:"server_name"`
		Transformation string  `json:"server_header_transformation"`
		Via            string  `json:"via"`
		HeadersKB      *uint32 `json:"max_request_headers_kb"`
		StreamIdle     *string `json:"stream_idle_timeout"`
		StreamFlush    *string `json:"stream_flush_timeout"`
		Normalize      *bool   `json:"normalize_path"`
		Merge          *bool   `json:"merge_slashes"`
		Escaped        string  `json:"path_with_escaped_slashes_action"`
		RequestID      *bool   `json:"generate_request_id"`
		ClientCert     string  `json:"forward_client_cert_details"`
		Scheme         struct {
			To string `json:"scheme_to_overwrite"`
		} `json:"scheme_header_transformation"`
		Early []struct {
			Config map[string]any `json:"typed_config"`
		} `json:"early_header_mutation_extensions"`
		AnswerID       *bool   `json:"always_set_request_id_in_response"`
		StripMatching  *bool   `json:"strip_matching_host_port"`
		StripAny       *bool   `json:"strip_any_host_port"`
		StripDot       *bool   `json:"strip_trailing_host_dot"`
		RequestTimeout *string `json:"request_timeout"`
		ForwardedPort  *bool   `json:"append_x_forwarded_port"`
		HeadersTimeout *string `json:"request_headers_timeout"`
		RemoteAddress  *bool   `json:"use_remote_address"`
		Hops           uint32  `json:"xff_num_trusted_hops"`
		SkipAppend     bool    `json:"skip_xff_append"`
		Detection      []struct {
			Config map[string]any `json:"typed_config"`
		} `json:"original_ip_detection_extensions"`
		Common struct {
			Headers     *uint32 `json:"max_headers_count"`
			Underscores string  `json:"headers_with_underscores_action"`
			Idle        *string `json:"idle_timeout"`
			Duration    *string `json:"max_connection_duration"`
			Stream      *string `json:"max_stream_duration"`
			Requests    *uint32 `json:"max_requests_per_connection"`
		} `json:"common_http_protocol_options"`
	}
	if err := decode(conf, &c); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	if n := c.HeadersKB; n != nil && (*n == 0 || *n > 8192) {
		return fmt.Errorf("http_connection_manager: max_request_headers_kb %d is not supported", *n)
	}
	if n := c.Common.Headers; n != nil && *n == 0 {
		return fmt.Errorf("http_connection_manager: max_headers_count 0 is not supported")
	}
	switch a := c.Common.Underscores; a {
	case "", "ALLOW", "REJECT_REQUEST", "DROP_HEADER":
	default:
		return fmt.Errorf("http_connection_manager: headers_with_underscores_action %s is not supported", a)
	}
	slashes, ok := map[string]string{"": "", "IMPLEMENTATION_SPECIFIC_DEFAULT": "", "KEEP_UNCHANGED": "",
		"UNESCAPE_AND_FORWARD": "decode", "UNESCAPE_AND_REDIRECT": "redirect", "REJECT_REQUEST": "reject"}[c.Escaped]
	if !ok {
		return fmt.Errorf("http_connection_manager: path_with_escaped_slashes_action %s is not supported", c.Escaped)
	}
	scheme, _ := conf["scheme_header_transformation"].(map[string]any)
	// match_upstream changes nothing: gRPC upstreams get the scheme of their
	// connection anyway, and HTTP/1.1 has none.
	if err := only(scheme, "scheme_to_overwrite", "match_upstream"); err != nil {
		return fmt.Errorf("http_connection_manager: scheme_header_transformation: %w", err)
	}
	switch s := c.Scheme.To; s {
	case "", "http", "https":
	default:
		return fmt.Errorf("http_connection_manager: scheme_to_overwrite %q is not supported", s)
	}
	proto, err := envoyProtocol(conf)
	if err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	var early []model.HeaderOps
	for _, e := range c.Early {
		ops, err := b.envoyEarlyHeaders(e.Config)
		if err != nil {
			return fmt.Errorf("http_connection_manager: early_header_mutation_extensions: %w", err)
		}
		early = append(early, ops...)
	}
	if err := checkClientCertDetails(c.ClientCert); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	keepCert := out.keepCert
	if m, ok := conf["forward_client_cert_matcher"].(map[string]any); ok {
		if keepCert != nil {
			return fmt.Errorf("http_connection_manager: only one forward_client_cert_matcher is supported")
		}
		if keepCert, err = clientCertMatcher(m); err != nil {
			return fmt.Errorf("http_connection_manager: forward_client_cert_matcher: %w", err)
		}
		if err := model.CheckAuthExpr(keepCert("false")); err != nil {
			return fmt.Errorf("http_connection_manager: forward_client_cert_matcher: %w", err)
		}
	}
	switch t := c.Transformation; t {
	case "", "OVERWRITE", "APPEND_IF_ABSENT", "PASS_THROUGH":
	default:
		return fmt.Errorf("http_connection_manager: server_header_transformation %s is not supported", t)
	}
	span := func(name string, v *string, zero time.Duration) (string, error) {
		if v == nil {
			return "", nil
		}
		d, err := time.ParseDuration(*v)
		if err == nil && d == 0 {
			d = zero
		}
		if err != nil || d < time.Millisecond {
			return "", fmt.Errorf("http_connection_manager: %s %q is not supported", name, *v)
		}
		return min(d, longestTimeout).Truncate(time.Millisecond).String(), nil
	}
	// Zero turns the idle timeout off.
	idle, err := span("idle_timeout", c.Common.Idle, longestTimeout)
	if err != nil {
		return err
	}
	duration, err := span("max_connection_duration", c.Common.Duration, 0)
	if err != nil {
		return err
	}
	// Zero turns these off too.
	streamIdle, err := span("stream_idle_timeout", c.StreamIdle, longestTimeout)
	if err != nil {
		return err
	}
	flush, err := span("stream_flush_timeout", c.StreamFlush, longestTimeout)
	if err != nil {
		return err
	}
	streamMax, err := span("max_stream_duration", c.Common.Stream, longestTimeout)
	if err != nil {
		return err
	}
	headers, err := span("request_headers_timeout", c.HeadersTimeout, longestTimeout)
	if err != nil {
		return err
	}
	whole, err := span("request_timeout", c.RequestTimeout, longestTimeout)
	if err != nil {
		return err
	}
	// The proxy accepts the streams that race with its GOAWAY for a round
	// trip, measured with a PING, so there is no time to set.
	if err := checkDrain(conf); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	for _, f := range []string{"drain_timeout", "drain_timeout_jitter"} {
		if _, ok := conf[f]; ok {
			warn(f + " has no effect: the proxy waits one round trip between its GOAWAY frames")
		}
	}
	closing, ok := conf["delayed_close_timeout"].(string)
	linger, err := span("delayed_close_timeout", &closing, 0)
	if ok && err != nil {
		// Zero closes at once.
		if d, bad := time.ParseDuration(closing); bad != nil || d != 0 {
			return err
		}
		h.LingeringClose, h.LingeringTime, h.LingeringTimeout = "off", "", ""
	} else if ok {
		h.LingeringClose, h.LingeringTime, h.LingeringTimeout = "on", linger, linger
	}
	addr := *id
	if r := c.RemoteAddress; r != nil {
		addr.remote = *r
	}
	// Merging a zero changes nothing.
	addr.hops = cmp.Or(c.Hops, addr.hops)
	addr.noAppend = addr.noAppend || c.SkipAppend
	for _, d := range c.Detection {
		if addr.detect {
			return fmt.Errorf("http_connection_manager: only one of original_ip_detection_extensions is supported")
		}
		if err := addr.detection(d.Config); err != nil {
			return fmt.Errorf("http_connection_manager: original_ip_detection_extensions: %w", err)
		}
	}
	if err := addr.addresses(conf); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	if addr.userAgent && !id.userAgent {
		warn("add_user_agent: X-Envoy-Downstream-Service-Node is not sent")
	}
	if addr.detect && (addr.remote || addr.hops > 0) {
		return fmt.Errorf("http_connection_manager: original_ip_detection_extensions cannot be mixed with use_remote_address and xff_num_trusted_hops")
	}
	port := ""
	if out.head != nil {
		port = out.head.StripHostPort
	}
	for _, m := range []struct {
		mode string
		on   *bool
	}{{"matching", c.StripMatching}, {"any", c.StripAny}} {
		switch {
		case m.on == nil:
		case !*m.on && port == m.mode:
			port = ""
		case *m.on && port != "" && port != m.mode:
			return fmt.Errorf("http_connection_manager: only one of strip_matching_host_port and strip_any_host_port can be set")
		case *m.on:
			port = m.mode
		}
	}
	if r, ok := conf["local_reply_config"].(map[string]any); ok {
		replies, err := b.envoyLocalReply(r, out.replies)
		if err != nil {
			return fmt.Errorf("http_connection_manager: local_reply_config: %w", err)
		}
		out.replies = replies
	}
	events := out.events
	if err := envoyLogOptions(conf, &events); err != nil {
		return fmt.Errorf("http_connection_manager: %w", err)
	}
	var logs []*model.AccessLogPolicy
	list, _ := conf["access_log"].([]any)
	for i, v := range list {
		m, _ := v.(map[string]any)
		l, err := b.envoyAccessLog(m, func(msg string) { warn("access_log: " + msg) })
		if err != nil {
			return fmt.Errorf("http_connection_manager: access_log[%d]: %w", i, err)
		}
		logs = append(logs, l)
	}
	trace, err := b.envoyTracing(conf["tracing"], func(msg string) { warn("tracing: " + msg) })
	if err != nil {
		return fmt.Errorf("http_connection_manager: tracing: %w", err)
	}
	if s, ok := conf["proxy_status_config"].(map[string]any); ok {
		status, err := envoyProxyStatus(s, out.proxyStatus)
		if err != nil {
			return fmt.Errorf("http_connection_manager: proxy_status_config: %w", err)
		}
		out.proxyStatus = status
	}
	out.keepCert = keepCert
	// Merging a list appends to it.
	out.logs, out.events = append(out.logs, logs...), events
	out.trace = out.trace.merge(trace)
	out.streamIdle = cmp.Or(streamIdle, out.streamIdle)
	out.streamMax = cmp.Or(streamMax, out.streamMax)
	h.FlushTimeout = cmp.Or(flush, h.FlushTimeout)
	h.KeepaliveTimeout = cmp.Or(idle, h.KeepaliveTimeout)
	h.KeepaliveTime = cmp.Or(duration, h.KeepaliveTime)
	if n := c.Common.Requests; n != nil {
		// Zero is no limit.
		h.KeepaliveRequests = cmp.Or(*n, math.MaxUint32)
	}
	if c.HeadersKB != nil || headers != "" || c.Common.Headers != nil || c.Common.Underscores != "" ||
		c.Normalize != nil || c.Merge != nil || c.Escaped != "" || c.RequestID != nil ||
		c.StripMatching != nil || c.StripAny != nil || c.StripDot != nil || whole != "" ||
		c.ClientCert != "" && c.ClientCert != "SANITIZE" || keepCert != nil || c.Scheme.To != "" || len(early) > 0 || !proto.empty() {
		out.head = cmp.Or(out.head, b.meshHead(b.gateway))
	}
	if out.head != nil {
		out.head.StripHostPort = port
		out.head.RequestTimeout = cmp.Or(whole, out.head.RequestTimeout)
		out.head.Scheme = cmp.Or(c.Scheme.To, out.head.Scheme)
		// Merging a list appends to it.
		out.head.EarlyHeaders = append(out.head.EarlyHeaders, early...)
	}
	if !proto.empty() {
		proto.apply(out.head)
	}
	if d := c.StripDot; d != nil {
		out.head.StripHostDot = *d
	}
	if n := c.Normalize; n != nil {
		out.head.NormalizePath = *n
	}
	// preserve_external_request_id changes nothing: a waypoint is no edge
	// proxy, so it always keeps the ID a request has.
	if g := c.RequestID; g != nil {
		out.head.GenerateRequestID = *g
	}
	// Merging SANITIZE, the zero value, changes nothing. The others but
	// ALWAYS_FORWARD_ONLY keep the header of mTLS connections only, which
	// those a waypoint reads requests from are not.
	if d := c.ClientCert; d != "" && d != "SANITIZE" {
		out.head.DropForwardedClientCert = d != "ALWAYS_FORWARD_ONLY"
	}
	if keepCert != nil {
		out.head.KeepClientCertExpr = keepCert(strconv.FormatBool(!out.head.DropForwardedClientCert))
	}
	if m := c.Merge; m != nil {
		mergeSlashes(out.head, *m)
	}
	if c.Escaped != "" {
		out.head.EscapedSlashes = slashes
	}
	if n := c.HeadersKB; n != nil {
		out.head.MaxSize = fmt.Sprintf("%dk", *n)
		out.head.LineSize = out.head.MaxSize
	}
	if headers != "" {
		out.head.Timeout = headers
	}
	if n := c.Common.Headers; n != nil {
		out.head.MaxHeaders = *n
	}
	if a := c.Common.Underscores; a != "" {
		out.head.Underscores, out.head.IgnoreInvalidHeaders = a == "ALLOW", nil
		if a == "REJECT_REQUEST" {
			out.head.IgnoreInvalidHeaders = new(bool)
		}
	}
	*id = addr
	id.server = cmp.Or(c.Server, id.server)
	id.transformation = cmp.Or(c.Transformation, id.transformation)
	id.via = cmp.Or(c.Via, id.via)
	if a := c.AnswerID; a != nil {
		id.requestID = *a
	}
	if p := c.ForwardedPort; p != nil {
		id.forwardedPort = *p
	}
	return nil
}

// checkDrain checks how long a connection manager waits between its two
// GOAWAY frames.
func checkDrain(conf map[string]any) error {
	var c struct {
		Timeout *string `json:"drain_timeout"`
		Jitter  struct {
			Value float64 `json:"value"`
		} `json:"drain_timeout_jitter"`
	}
	if err := decode(conf, &c); err != nil {
		return err
	}
	if t := c.Timeout; t != nil {
		if d, err := time.ParseDuration(*t); err != nil || d < 0 {
			return fmt.Errorf("drain_timeout %q is not supported", *t)
		}
	}
	if v := c.Jitter.Value; v < 0 || v > 100 {
		return fmt.Errorf("drain_timeout_jitter %v is not a percentage", v)
	}
	return nil
}

// envoyProtocol checks the settings of a connection manager that the proxy
// either has no other way for or always follows, and returns the rest.
func envoyProtocol(conf map[string]any) (*envoyProto, error) {
	http1, _ := conf["http_protocol_options"].(map[string]any)
	if err := only(http1, "accept_http_10", "allow_absolute_url", "allow_chunked_length", "header_key_format",
		"override_stream_error_on_invalid_http_message"); err != nil {
		return nil, fmt.Errorf("http_protocol_options: %w", err)
	}
	var c struct {
		HTTP1 struct {
			Absolute *bool          `json:"allow_absolute_url"`
			Chunked  *bool          `json:"allow_chunked_length"`
			Keep     *bool          `json:"override_stream_error_on_invalid_http_message"`
			Keys     map[string]any `json:"header_key_format"`
		} `json:"http_protocol_options"`
		Upgrades []map[string]any `json:"upgrade_configs"`
		Codec    any              `json:"codec_type"`
		Keep     *bool            `json:"stream_error_on_invalid_http_message"`
		Continue bool             `json:"proxy_100_continue"`
		Ports    struct {
			HTTPS []uint32 `json:"https_destination_ports"`
			HTTP  []uint32 `json:"http_destination_ports"`
		} `json:"forward_proto_config"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	switch {
	case c.HTTP1.Absolute != nil && !*c.HTTP1.Absolute:
		return nil, fmt.Errorf("allow_absolute_url false is not supported")
	case c.Codec != nil && c.Codec != "AUTO" && c.Codec != 0.0:
		return nil, fmt.Errorf("codec_type %v is not supported", c.Codec)
	}
	if k := c.HTTP1.Keys; len(k) > 0 {
		// Names pass through as they are.
		f, _ := k["stateful_formatter"].(map[string]any)
		if typ, _ := typedConfig(f["typed_config"]); typ != "envoy.extensions.http.header_formatters.preserve_case.v3.PreserveCaseFormatterConfig" {
			return nil, fmt.Errorf("header_key_format other than preserve_case is not supported")
		}
	}
	// Requests may switch to any other protocol.
	var refused []string
	for _, u := range c.Upgrades {
		name, _ := u["upgrade_type"].(string)
		if err := only(u, "upgrade_type", "enabled"); err != nil {
			return nil, fmt.Errorf("upgrade_configs: %w", err)
		}
		if on, ok := u["enabled"].(bool); ok && !on {
			refused = append(refused, name)
		}
		if name == "" || strings.EqualFold(name, "websocket") {
			return nil, fmt.Errorf("upgrade_configs: %q is empty or one Istio has already", name)
		}
	}
	h2, err := envoyHTTP2(conf["http2_protocol_options"])
	if err != nil {
		return nil, fmt.Errorf("http2_protocol_options: %w", err)
	}
	ports, _ := conf["forward_proto_config"].(map[string]any)
	if err := only(ports, "https_destination_ports", "http_destination_ports"); err != nil {
		return nil, fmt.Errorf("forward_proto_config: %w", err)
	}
	if id, ok := conf["request_id_extension"].(map[string]any); ok {
		typ, own := typedConfig(id["typed_config"])
		if typ != "envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig" {
			return nil, fmt.Errorf("request_id_extension %q is not supported", typ)
		}
		if err := only(own, "pack_trace_reason", "use_request_id_for_trace_sampling"); err != nil {
			return nil, fmt.Errorf("request_id_extension: %w", err)
		}
		// The proxy never writes the trace decision into the ID.
		if on, ok := own["pack_trace_reason"].(bool); !ok || on {
			return nil, fmt.Errorf("request_id_extension: only pack_trace_reason false is supported")
		}
		if on, ok := own["use_request_id_for_trace_sampling"].(bool); !ok || on {
			return nil, fmt.Errorf("request_id_extension: only use_request_id_for_trace_sampling false is supported")
		}
	}
	keep := c.HTTP1.Keep
	if keep == nil {
		keep = c.Keep
	}
	return &envoyProto{chunked: c.HTTP1.Chunked, keep: keep, expect: c.Continue, refused: refused,
		https: c.Ports.HTTPS, http: c.Ports.HTTP, http2: h2}, nil
}

// envoyProto is what a patch says of the protocol of clients; nil or empty
// where it says nothing.
type envoyProto struct {
	chunked, keep *bool
	expect        bool
	refused       []string
	https, http   []uint32
	http2         *model.HTTP2Settings
}

func (p *envoyProto) empty() bool { return reflect.ValueOf(*p).IsZero() }

// apply merges p into h: lists grow, and zeros change nothing.
func (p *envoyProto) apply(h *model.RequestHead) {
	if p.chunked != nil {
		h.AllowChunkedLength = *p.chunked
	}
	if p.keep != nil {
		h.KeepInvalid = *p.keep
	}
	h.ForwardExpect = h.ForwardExpect || p.expect
	h.RefusedUpgrades = append(h.RefusedUpgrades, p.refused...)
	h.HTTPSPorts = append(h.HTTPSPorts, p.https...)
	h.HTTPPorts = append(h.HTTPPorts, p.http...)
	if n := p.http2; n != nil {
		var old model.HTTP2Settings
		if h.HTTP2 != nil {
			old = *h.HTTP2
		}
		h.HTTP2 = &model.HTTP2Settings{
			MaxConcurrentStreams: cmp.Or(n.MaxConcurrentStreams, old.MaxConcurrentStreams),
			StreamWindow:         cmp.Or(n.StreamWindow, old.StreamWindow),
			ConnectionWindow:     cmp.Or(n.ConnectionWindow, old.ConnectionWindow),
			PingInterval:         cmp.Or(n.PingInterval, old.PingInterval),
			PingTimeout:          cmp.Or(n.PingTimeout, old.PingTimeout),
		}
	}
}

// envoyHTTP2 reads Http2ProtocolOptions; nil when there are none.
func envoyHTTP2(v any) (*model.HTTP2Settings, error) {
	conf, _ := v.(map[string]any)
	if len(conf) == 0 {
		return nil, nil
	}
	ping, _ := conf["connection_keepalive"].(map[string]any)
	if err := cmp.Or(
		only(conf, "max_concurrent_streams", "initial_stream_window_size", "initial_connection_window_size", "connection_keepalive"),
		only(ping, "interval", "timeout"),
	); err != nil {
		return nil, err
	}
	var c struct {
		Streams    uint32 `json:"max_concurrent_streams"`
		Stream     uint32 `json:"initial_stream_window_size"`
		Connection uint32 `json:"initial_connection_window_size"`
		Ping       struct {
			Interval string `json:"interval"`
			Timeout  string `json:"timeout"`
		} `json:"connection_keepalive"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	for _, w := range []uint32{c.Stream, c.Connection} {
		if w != 0 && (w < 65535 || w > math.MaxInt32) {
			return nil, fmt.Errorf("window size %d is not between 65535 and 2147483647", w)
		}
	}
	for _, d := range []string{c.Ping.Interval, c.Ping.Timeout} {
		if d == "" {
			continue
		}
		if t, err := time.ParseDuration(d); err != nil || t < time.Millisecond || t > longestTimeout {
			return nil, fmt.Errorf("connection_keepalive: %q is not supported", d)
		}
	}
	return &model.HTTP2Settings{MaxConcurrentStreams: c.Streams, StreamWindow: c.Stream, ConnectionWindow: c.Connection,
		PingInterval: c.Ping.Interval, PingTimeout: c.Ping.Timeout}, nil
}

const earlyHeaderType = "envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation"

// envoyEarlyHeaders is what an extension changes in the headers of requests
// before anything else reads them.
func (b *builder) envoyEarlyHeaders(v map[string]any) ([]model.HeaderOps, error) {
	typ, conf := typedConfig(v)
	if typ != earlyHeaderType {
		return nil, fmt.Errorf("%q is not supported", typ)
	}
	if err := only(conf, "mutations"); err != nil {
		return nil, err
	}
	all, err := b.envoyMutations(conf["mutations"], false)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if err := all[i].Check(); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// envoyIdentity is how the connection manager names itself in messages.
type envoyIdentity struct {
	server, transformation, via string
	// Responses tell the X-Request-Id of the request.
	requestID bool
	// Requests without an X-Forwarded-Port get the port they came to.
	forwardedPort bool
	port          int32
	// The client is the connection's, which X-Forwarded-For is told of.
	remote   bool
	noAppend bool
	// Proxies in front that X-Forwarded-For is trusted from.
	hops uint32
	// An extension reads X-Forwarded-For: past detectHops, or past the CIDRs
	// in trusted, joined with ",".
	detect, detectAppend bool
	detectHops           uint32
	trusted              string
	// Requests from the networks in internal, joined with ",", are internal.
	internalSet bool
	internal    string
	// Upstreams are told the name of the waypoint.
	userAgent bool
}

const xffDetectionType = "envoy.extensions.http.original_ip_detection.xff.v3.XffConfig"

// detection reads an extension that finds the client of a request.
func (id *envoyIdentity) detection(v map[string]any) error {
	typ, conf := typedConfig(v)
	if typ != xffDetectionType {
		return fmt.Errorf("%q is not supported", typ)
	}
	if err := only(conf, "xff_num_trusted_hops", "xff_trusted_cidrs", "skip_xff_append"); err != nil {
		return err
	}
	var c struct {
		Hops  uint32 `json:"xff_num_trusted_hops"`
		CIDRs *struct {
			List []map[string]any `json:"cidrs"`
		} `json:"xff_trusted_cidrs"`
		Skip *bool `json:"skip_xff_append"`
	}
	if err := decode(conf, &c); err != nil {
		return err
	}
	var trusted []string
	if c.CIDRs != nil {
		if c.Hops > 0 {
			return fmt.Errorf("only one of xff_num_trusted_hops and xff_trusted_cidrs can be set")
		}
		for _, o := range c.CIDRs.List {
			p, err := envoyCIDR(o)
			if err != nil {
				return err
			}
			trusted = append(trusted, p)
		}
	}
	id.detect, id.detectHops, id.trusted = true, c.Hops, strings.Join(trusted, ",")
	id.detectAppend = c.Skip != nil && !*c.Skip
	return nil
}

// client is where the address of a request's client is from: ztunnel tells
// the connection's, X-Forwarded-For the one outside.
func (id envoyIdentity) client() *model.RealIPPolicy {
	p := &model.RealIPPolicy{From: []string{"127.0.0.1", "::1"}, Header: model.RealIPProxyProtocol}
	hops := id.hops
	if id.detect {
		hops = id.detectHops
	}
	switch {
	case id.trusted != "":
		p.ForwardedFrom = strings.Split(id.trusted, ",")
	case id.remote:
		p.ForwardedHop = hops
	case hops < math.MaxUint32:
		p.ForwardedHop = hops + 1
	}
	return p
}

// meshIdentity is what the proxyHeaders of the mesh say for port.
func (b *builder) meshIdentity(port int32) envoyIdentity {
	ph := &b.w.mesh.DefaultConfig.ProxyHeaders
	id := envoyIdentity{server: ph.Server.Value, forwardedPort: ph.ForwardedPort.Enabled, port: port}
	if ph.Server.Disabled {
		id.server, id.transformation = "", "PASS_THROUGH"
	}
	return id
}

// envoyIdentity are the headers for id; nil when it asks for none.
func (b *builder) envoyIdentity(id envoyIdentity) (*model.HeadersPolicy, error) {
	h := &model.HeadersPolicy{Response: model.HeaderOps{Always: true}}
	// Plain strings: their % starts no variable.
	server, err := b.envoyValue(strings.ReplaceAll(id.server, "%", "%%"))
	if err != nil {
		return nil, fmt.Errorf("server_name: %w", err)
	}
	via, err := b.envoyValue(strings.ReplaceAll(id.via, "%", "%%"))
	if err != nil {
		return nil, fmt.Errorf("via: %w", err)
	}
	switch id.transformation {
	case "APPEND_IF_ABSENT":
		if server == "" {
			return nil, fmt.Errorf("server_header_transformation APPEND_IF_ABSENT needs a server_name")
		}
		h.Response.Add = []model.HeaderValue{{Name: "Server", Value: server, When: "absent"}}
		fallthrough
	case "PASS_THROUGH":
		// In place of the proxy's own; not sent when the upstream has none.
		h.Response.Set = map[string]string{"Server": "$upstream_http_server"}
	default:
		if server != "" {
			h.Response.Set = map[string]string{"Server": server}
		}
	}
	if via != "" {
		h.Request.Add = []model.HeaderValue{{Name: "Via", Value: via}}
		h.Response.Add = append(h.Response.Add, h.Request.Add...)
	}
	if id.requestID {
		if h.Response.Set == nil {
			h.Response.Set = map[string]string{}
		}
		h.Response.Set["X-Request-Id"] = "$http_x_request_id"
	}
	// Without a trusted proxy in front, what the client says of itself is
	// replaced.
	edge := id.remote && id.hops == 0
	if edge {
		h.Request.Set = map[string]string{"X-Forwarded-Proto": "$scheme"}
	}
	if port := strconv.Itoa(int(id.port)); id.forwardedPort && edge {
		h.Request.Set["X-Forwarded-Port"] = port
	} else if id.forwardedPort {
		h.Request.Add = append(h.Request.Add, model.HeaderValue{Name: "X-Forwarded-Port", Value: port, When: model.HeaderAbsent})
	}
	if id.remote && !id.noAppend || id.detectAppend {
		h.Request.Add = append(h.Request.Add,
			model.HeaderValue{Name: "X-Forwarded-For", Value: "$proxy_protocol_addr", When: model.HeaderAbsent},
			model.HeaderValue{Name: "X-Forwarded-For", Value: "$http_x_forwarded_for,$proxy_protocol_addr", When: model.HeaderPresent})
	}
	if h.Response.Set == nil && h.Request.Set == nil && h.Request.Add == nil {
		return nil, nil
	}
	return h, nil
}

// envoyEntry is an HTTP filter of a chain and the patch it is from; the
// router is from none.
type envoyEntry struct {
	name  string
	typ   string
	conf  map[string]any
	from  *envoyFilter
	patch int
}

// envoyMerge is a patch of the filters named sub, all of them when empty.
type envoyMerge struct {
	envoyEntry
	sub          string
	replaceLists bool
}

// envoyChain are the HTTP filters of a site in order. Those istiod adds
// itself, other than the router, are not in it.
type envoyChain []envoyEntry

func (c *envoyChain) find(sub string) int {
	return slices.IndexFunc(*c, func(e envoyEntry) bool { return e.name == sub })
}

// apply does op with e at the first filter named sub, as istiod does.
func (c *envoyChain) apply(op, sub string, e envoyEntry) error {
	at := c.find(sub)
	switch op {
	case "ADD":
		at = len(*c)
	case "INSERT_FIRST":
		at = 0
	case "INSERT_BEFORE":
		if sub == "" {
			at = 0
		}
	case "INSERT_AFTER":
		if sub == "" {
			at = len(*c)
		} else if at >= 0 {
			at++
		}
	case "REMOVE", "REPLACE":
		if sub == "" {
			return fmt.Errorf("%s needs a subFilter", op)
		}
		if sub == routerFilter {
			return fmt.Errorf("%s of %s is not supported", op, routerFilter)
		}
	default:
		return fmt.Errorf("operation %s of HTTP_FILTER is not supported", op)
	}
	if at < 0 {
		return fmt.Errorf("%s: there is no HTTP filter %s", op, sub)
	}
	switch op {
	case "REMOVE":
		*c = slices.DeleteFunc(*c, func(e envoyEntry) bool { return e.name == sub })
	case "REPLACE":
		(*c)[at] = e
	default:
		*c = slices.Insert(*c, at, e)
	}
	return nil
}

// merge puts the settings of m into the filters of its type it names.
func (c envoyChain) merge(m envoyMerge) error {
	found := false
	for i := range c {
		e := &c[i]
		if e.from == nil || m.sub != "" && e.name != m.sub || m.typ != "" && e.typ != m.typ {
			continue
		}
		found = true
		e.name = cmp.Or(m.name, e.name)
		e.conf = mergeFields(e.conf, m.conf, m.replaceLists)
	}
	if !found {
		return fmt.Errorf("MERGE: there is no HTTP filter %s", cmp.Or(m.sub, m.typ))
	}
	return nil
}

// mergeFields is a with the fields of b, merged as protobuf does: messages
// field by field, lists one after the other unless they are replaced.
func mergeFields(a, b map[string]any, replaceLists bool) map[string]any {
	out := maps.Clone(a)
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range b {
		switch v := v.(type) {
		case map[string]any:
			if old, ok := out[k].(map[string]any); ok {
				out[k] = mergeFields(old, v, replaceLists)
				continue
			}
		case []any:
			if old, ok := out[k].([]any); ok && !replaceLists {
				out[k] = slices.Concat(old, v)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// subFilter is the HTTP filter p is placed by.
func (p *envoyPatch) subFilter() string {
	if l := p.Match.Listener; l != nil && l.FilterChain != nil && l.FilterChain.Filter != nil && l.FilterChain.Filter.SubFilter != nil {
		return l.FilterChain.Filter.SubFilter.Name
	}
	return ""
}

// snakeKeys names the fields of v as the proto does: protobuf JSON takes
// both request_headers_to_add and requestHeadersToAdd.
func snakeKeys(v any) any {
	switch v := v.(type) {
	case map[string]any:
		if typ, _ := v["@type"].(string); strings.HasSuffix(typ, "/google.protobuf.Struct") {
			return v // the user's own JSON
		}
		out := make(map[string]any, len(v))
		for k, e := range v {
			k = snakeKey(k)
			switch m, _ := e.(map[string]any); {
			case m != nil && (k == "key_values" || k == "json_format" || k == "typed_json_format"):
				out[k] = m
			case m != nil && slices.Contains([]string{"providers", "requirement_map", "policies", "map"}, k):
				// Maps, whose keys are names the user chose.
				named := make(map[string]any, len(m))
				for name, e := range m {
					named[name] = snakeKeys(e)
				}
				out[k] = named
			default:
				out[k] = snakeKeys(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = snakeKeys(e)
		}
		return out
	}
	return v
}

func snakeKey(k string) string {
	// Names of filters and types are no fields.
	if strings.ContainsAny(k, ".@/-") {
		return k
	}
	var s strings.Builder
	for _, r := range k {
		if unicode.IsUpper(r) {
			s.WriteByte('_')
		}
		s.WriteRune(unicode.ToLower(r))
	}
	return s.String()
}

// typedConfig is the message name and the fields of an Any, also one
// wrapped in a TypedStruct.
func typedConfig(v any) (string, map[string]any) {
	m, _ := v.(map[string]any)
	typ, _ := m["@type"].(string)
	if strings.HasSuffix(typ, ".TypedStruct") {
		typ, _ = m["type_url"].(string)
		m, _ = m["value"].(map[string]any)
	}
	m = maps.Clone(m)
	delete(m, "@type")
	return typ[strings.LastIndex(typ, "/")+1:], m
}

// only fails when m has a field that is not one of names.
func only(m map[string]any, names ...string) error {
	var other []string
	for k := range m {
		if !slices.Contains(names, k) {
			other = append(other, k)
		}
	}
	if len(other) == 0 {
		return nil
	}
	slices.Sort(other)
	return fmt.Errorf("%s not supported", strings.Join(other, ", "))
}

// decode reads v, parsed JSON, into out.
func decode(v, out any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

type envoyHeader struct {
	Header struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"header"`
	Append       *bool  `json:"append"`
	AppendAction string `json:"append_action"`
}

// envoyHeaders adds the header changes of a route patch to h.
func (b *builder) envoyHeaders(value map[string]any, h *model.HeadersPolicy) error {
	if err := only(value, "typed_per_filter_config", "rate_limits", "request_headers_to_add", "request_headers_to_remove",
		"response_headers_to_add", "response_headers_to_remove"); err != nil {
		return err
	}
	for _, d := range []struct {
		prefix string
		ops    *model.HeaderOps
		resp   bool
	}{{"request", &h.Request, false}, {"response", &h.Response, true}} {
		var add []envoyHeader
		var remove []string
		if err := decode(value[d.prefix+"_headers_to_add"], &add); err != nil {
			return fmt.Errorf("%s_headers_to_add: %w", d.prefix, err)
		}
		if err := decode(value[d.prefix+"_headers_to_remove"], &remove); err != nil {
			return fmt.Errorf("%s_headers_to_remove: %w", d.prefix, err)
		}
		for _, a := range add {
			if err := b.envoyHeaderOp(a, d.ops, d.resp); err != nil {
				return err
			}
		}
		d.ops.Remove = append(d.ops.Remove, remove...)
	}
	return nil
}

// envoyHeaderOp adds the change a makes to ops, of responses when resp.
func (b *builder) envoyHeaderOp(a envoyHeader, ops *model.HeaderOps, resp bool) error {
	k, v := a.Header.Key, a.Header.Value
	if v == "" {
		return nil // Envoy leaves out empty values
	}
	v, err := b.envoyValue(v)
	if err != nil {
		return fmt.Errorf("header %s: %w", k, err)
	}
	action := a.AppendAction
	if a.Append != nil && !*a.Append {
		action = "OVERWRITE_IF_EXISTS_OR_ADD"
	}
	switch action {
	case "", "APPEND_IF_EXISTS_OR_ADD":
		ops.Add = append(ops.Add, model.HeaderValue{Name: k, Value: v, Always: resp})
	case "OVERWRITE_IF_EXISTS_OR_ADD":
		if ops.Set == nil {
			ops.Set = map[string]string{}
		}
		ops.Set[k] = v
		ops.Always = resp
	case "ADD_IF_ABSENT":
		ops.Add = append(ops.Add, model.HeaderValue{Name: k, Value: v, Always: resp, When: model.HeaderAbsent})
	case "OVERWRITE_IF_EXISTS":
		ops.Add = append(ops.Add, model.HeaderValue{Name: k, Value: v, Always: resp, When: model.HeaderPresent})
	default:
		return fmt.Errorf("header %s: append_action %s is not supported", k, action)
	}
	return nil
}

// envoyHeaderMutation is what a header_mutation filter does to requests and
// to responses. Each list applies in order.
func (b *builder) envoyHeaderMutation(conf map[string]any) (req, resp []model.HeaderOps, err error) {
	mutations, _ := conf["mutations"].(map[string]any)
	if err := cmp.Or(only(conf, "mutations"), only(mutations, "request_mutations", "response_mutations")); err != nil {
		return nil, nil, fmt.Errorf("header_mutation: %w", err)
	}
	if req, err = b.envoyMutations(mutations["request_mutations"], false); err == nil {
		resp, err = b.envoyMutations(mutations["response_mutations"], true)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("header_mutation: %w", err)
	}
	return req, resp, nil
}

func (b *builder) envoyMutations(v any, resp bool) ([]model.HeaderOps, error) {
	var ms []map[string]any
	if err := decode(v, &ms); err != nil {
		return nil, err
	}
	var out []model.HeaderOps
	seen := map[string]bool{}
	for _, m := range ms {
		if err := only(m, "remove", "append"); err != nil {
			return nil, err
		}
		var a envoyHeader
		if err := decode(m["append"], &a); err != nil {
			return nil, err
		}
		remove, _ := m["remove"].(string)
		name := strings.ToLower(cmp.Or(remove, a.Header.Key))
		if name == "" {
			return nil, fmt.Errorf("a mutation needs remove or append")
		}
		// One HeaderOps has no order between changes of the same header.
		if len(out) == 0 || seen[name] {
			out = append(out, model.HeaderOps{})
			clear(seen)
		}
		seen[name] = true
		ops := &out[len(out)-1]
		if remove != "" {
			ops.Remove = append(ops.Remove, remove)
		} else if err := b.envoyHeaderOp(a, ops, resp); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// envoyBandwidth is the shared rate of a bandwidth_limit filter, nil when it
// is off. An error beside a policy names a setting that was left out.
func envoyBandwidth(conf map[string]any) (*model.BandwidthPolicy, error) {
	fail := func(err error) (*model.BandwidthPolicy, error) {
		return nil, fmt.Errorf("bandwidth_limit: %w", err)
	}
	var c struct {
		Mode any `json:"enable_mode"`
		// Protobuf JSON writes 64-bit numbers as strings too.
		Kbps    json.Number `json:"limit_kbps"`
		Enabled *struct {
			Default *bool `json:"default_value"`
		} `json:"runtime_enabled"`
		Trailers bool `json:"enable_response_trailers"`
	}
	// How often waiting bodies go on does not change the rate.
	if err := cmp.Or(only(conf, "stat_prefix", "enable_mode", "limit_kbps", "fill_interval", "runtime_enabled",
		"enable_response_trailers", "response_trailer_prefix"), decode(conf, &c)); err != nil {
		return fail(err)
	}
	var shared string
	switch c.Mode {
	case nil, "DISABLED", 0.0:
		return nil, nil
	case "REQUEST", 1.0:
		shared = "request"
	case "RESPONSE", 2.0:
		shared = "response"
	case "REQUEST_AND_RESPONSE", 3.0:
		shared = "both"
	default:
		return fail(fmt.Errorf("enable_mode %v is not supported", c.Mode))
	}
	if c.Enabled != nil && c.Enabled.Default != nil && !*c.Enabled.Default {
		return nil, nil
	}
	if c.Kbps == "" {
		return fail(fmt.Errorf("limit_kbps is required"))
	}
	kbps, err := strconv.ParseUint(c.Kbps.String(), 10, 64)
	if err != nil || kbps == 0 {
		return fail(fmt.Errorf("limit_kbps %s is not a positive whole number", c.Kbps))
	}
	pol := &model.BandwidthPolicy{Rate: strconv.FormatUint(kbps, 10) + "k", Shared: shared}
	if c.Trailers {
		return pol, fmt.Errorf("bandwidth_limit: enable_response_trailers is not supported; the limit applies without them")
	}
	return pol, nil
}

// envoyAdaptive is the limit of an adaptive_concurrency filter, nil when it is
// off. Our limit takes the lowest latency of the window as minRTT instead of
// holding requests back to measure it, so how Envoy measures (request_count,
// min_concurrency, jitter) does not matter here, except that min_concurrency
// is the default of min_concurrency_limit.
func envoyAdaptive(conf map[string]any) (*model.AdaptiveConcurrency, error) {
	fail := func(err error) (*model.AdaptiveConcurrency, error) {
		return nil, fmt.Errorf("adaptive_concurrency: %w", err)
	}
	type percent struct {
		Value float64 `json:"value"`
	}
	var c struct {
		Gradient *struct {
			Percentile *percent `json:"sample_aggregate_percentile"`
			Limit      struct {
				Max      uint32 `json:"max_concurrency_limit"`
				Min      uint32 `json:"min_concurrency_limit"`
				Interval string `json:"concurrency_update_interval"`
			} `json:"concurrency_limit_params"`
			MinRTT struct {
				Interval string   `json:"interval"`
				Fixed    string   `json:"fixed_value"`
				Requests uint32   `json:"request_count"`
				Jitter   percent  `json:"jitter"`
				Min      uint32   `json:"min_concurrency"`
				Buffer   *percent `json:"buffer"`
			} `json:"min_rtt_calc_params"`
		} `json:"gradient_controller_config"`
		Enabled struct {
			Default *bool `json:"default_value"`
		} `json:"enabled"`
		Status struct {
			Code any `json:"code"`
		} `json:"concurrency_limit_exceeded_status"`
	}
	if err := cmp.Or(only(conf, "gradient_controller_config", "enabled", "concurrency_limit_exceeded_status"), decode(conf, &c)); err != nil {
		return fail(err)
	}
	if c.Enabled.Default != nil && !*c.Enabled.Default {
		return nil, nil
	}
	g := c.Gradient
	if g == nil {
		return fail(fmt.Errorf("gradient_controller_config is required"))
	}
	if g.Limit.Interval == "" || g.MinRTT.Interval == "" && g.MinRTT.Fixed == "" {
		return fail(fmt.Errorf("concurrency_update_interval and one of min_rtt_calc_params.interval and fixed_value are required"))
	}
	a := &model.AdaptiveConcurrency{
		Interval: g.Limit.Interval, MinRTTWindow: g.MinRTT.Interval, FixedMinRTT: g.MinRTT.Fixed,
		MaxLimit: g.Limit.Max, MinLimit: cmp.Or(g.Limit.Min, g.MinRTT.Min),
	}
	for _, p := range []struct {
		name string
		in   *percent
		def  float64
		out  *uint32
	}{
		{"sample_aggregate_percentile", g.Percentile, 50, &a.Percentile},
		{"buffer", g.MinRTT.Buffer, 25, &a.TolerancePercent},
	} {
		v := p.def
		if p.in != nil {
			v = p.in.Value
		}
		if v < 1 || v > 100 || v != math.Trunc(v) {
			return fail(fmt.Errorf("%s %v%% is not supported, only whole percents from 1", p.name, v))
		}
		*p.out = uint32(v)
	}
	switch code := c.Status.Code.(type) {
	case nil:
	case float64:
		// Envoy takes a status below 400 as 503.
		if code >= 400 {
			a.Status = uint32(code)
		}
	default:
		return fail(fmt.Errorf("concurrency_limit_exceeded_status.code must be a number"))
	}
	probe := &model.Upstream{Meta: model.Meta{ID: "up_probe", Name: "probe"}, Spec: model.UpstreamSpec{
		Targets: []model.Target{{Address: "127.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{Adaptive: a},
	}}
	if es := model.Validate(probe); len(es) > 0 {
		return fail(es.Err())
	}
	return a, nil
}

// envoyAdmission is the policy of an admission_control filter, nil when it is
// off.
func envoyAdmission(conf map[string]any) (*model.AdmissionPolicy, error) {
	fail := func(err error) (*model.AdmissionPolicy, error) {
		return nil, fmt.Errorf("admission_control: %w", err)
	}
	type percent struct {
		Default struct {
			Value float64 `json:"value"`
		} `json:"default_value"`
	}
	var c struct {
		Enabled struct {
			Default *bool `json:"default_value"`
		} `json:"enabled"`
		Criteria *struct {
			HTTP *struct {
				Status []struct {
					Start uint32 `json:"start"`
					End   uint32 `json:"end"`
				} `json:"http_success_status"`
			} `json:"http_criteria"`
			GRPC *struct {
				Status []uint32 `json:"grpc_success_status"`
			} `json:"grpc_criteria"`
		} `json:"success_criteria"`
		Window     string `json:"sampling_window"`
		Aggression *struct {
			Default float64 `json:"default_value"`
		} `json:"aggression"`
		Threshold *percent `json:"sr_threshold"`
		RPS       struct {
			Default uint32 `json:"default_value"`
		} `json:"rps_threshold"`
		MaxRejection *percent `json:"max_rejection_probability"`
	}
	if err := cmp.Or(only(conf, "enabled", "success_criteria", "sampling_window", "aggression", "sr_threshold", "rps_threshold",
		"max_rejection_probability"), decode(conf, &c)); err != nil {
		return fail(err)
	}
	if c.Enabled.Default != nil && !*c.Enabled.Default {
		return nil, nil
	}
	if c.Criteria == nil {
		return fail(fmt.Errorf("success_criteria is required"))
	}
	pol := &model.AdmissionPolicy{Window: c.Window, MinRPS: c.RPS.Default}
	if h := c.Criteria.HTTP; h != nil {
		if len(h.Status) == 0 {
			return fail(fmt.Errorf("http_success_status is required"))
		}
		for _, r := range h.Status {
			// The end is not part of an Envoy range.
			if r.Start < 100 || r.End > 600 || r.Start >= r.End {
				return fail(fmt.Errorf("http_success_status [%d, %d) is not a range of statuses", r.Start, r.End))
			}
			pol.HTTPSuccess = append(pol.HTTPSuccess, model.StatusRange{First: r.Start, Last: r.End - 1})
		}
	}
	if g := c.Criteria.GRPC; g != nil {
		if len(g.Status) == 0 {
			return fail(fmt.Errorf("grpc_success_status is required"))
		}
		pol.GRPCSuccess = g.Status
	}
	if c.Aggression != nil {
		// Envoy takes less than 1 as 1.
		pol.Aggression = max(c.Aggression.Default, 1)
	}
	if t := c.Threshold; t != nil {
		if t.Default.Value < 1 {
			return fail(fmt.Errorf("sr_threshold must be at least 1%%"))
		}
		pol.Threshold = fmt.Sprintf("%.2f%%", min(t.Default.Value, 100))
	}
	if m := c.MaxRejection; m != nil {
		pol.MaxRejection = fmt.Sprintf("%.2f%%", min(m.Default.Value, 100))
	}
	return pol, nil
}

// envoyBodyLimit is the request body limit of a buffer or body_size_limit
// filter, in bytes. Zero, which only the latter may have, is no limit.
func envoyBodyLimit(typ string, conf map[string]any) (uint64, error) {
	name, bits := "body_size_limit", 63
	if typ == bufferFilterType {
		name, bits = "buffer", 32
	}
	// A 64-bit number may be written as a string.
	var v json.Number
	if err := cmp.Or(only(conf, "max_request_bytes"), decode(conf["max_request_bytes"], &v)); err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	n, err := strconv.ParseUint(cmp.Or(v.String(), "0"), 10, bits)
	if err != nil {
		return 0, fmt.Errorf("%s: max_request_bytes %s is not supported", name, v)
	}
	if n == 0 && typ == bufferFilterType {
		return 0, fmt.Errorf("buffer: max_request_bytes is required")
	}
	return n, nil
}

// envoyTranscoder is the transcoder of a grpc_json_transcoder filter.
func envoyTranscoder(conf map[string]any) (*model.GrpcTranscoder, error) {
	fail := func(err error) (*model.GrpcTranscoder, error) {
		return nil, fmt.Errorf("grpc_json_transcoder: %w", err)
	}
	var c struct {
		Descriptors string   `json:"proto_descriptor_bin"`
		Services    []string `json:"services"`
		Print       struct {
			Primitives bool `json:"always_print_primitive_fields"`
			EnumInts   bool `json:"always_print_enums_as_ints"`
			ProtoNames bool `json:"preserve_proto_field_names"`
			Lines      bool `json:"stream_newline_delimited"`
			Events     bool `json:"stream_sse_style_delimited"`
		} `json:"print_options"`
		AutoMapping   bool     `json:"auto_mapping"`
		Ignored       []string `json:"ignored_query_parameters"`
		IgnoreUnknown bool     `json:"ignore_unknown_query_parameters"`
		ConvertStatus bool     `json:"convert_grpc_status"`
		Validation    struct {
			Method bool `json:"reject_unknown_method"`
			Query  bool `json:"reject_unknown_query_parameters"`
		} `json:"request_validation_options"`
	}
	print, _ := conf["print_options"].(map[string]any)
	validation, _ := conf["request_validation_options"].(map[string]any)
	// Routes are always chosen by the incoming request, and whitespace
	// changes no value.
	if err := cmp.Or(
		only(conf, "proto_descriptor_bin", "services", "print_options", "auto_mapping", "ignored_query_parameters",
			"ignore_unknown_query_parameters", "convert_grpc_status", "request_validation_options", "match_incoming_request_route"),
		only(print, "add_whitespace", "always_print_primitive_fields", "always_print_enums_as_ints",
			"preserve_proto_field_names", "stream_newline_delimited", "stream_sse_style_delimited"),
		only(validation, "reject_unknown_method", "reject_unknown_query_parameters"),
		decode(conf, &c),
	); err != nil {
		return fail(err)
	}
	if c.Descriptors == "" || len(c.Services) == 0 {
		return fail(fmt.Errorf("proto_descriptor_bin and services are required"))
	}
	if !c.IgnoreUnknown && c.Validation.Method != c.Validation.Query {
		return fail(fmt.Errorf("reject_unknown_method and reject_unknown_query_parameters must be the same"))
	}
	t := &model.GrpcTranscoder{
		Descriptors: c.Descriptors, Services: c.Services, PassUnmatched: !c.Validation.Method,
		OmitDefaults: !c.Print.Primitives, EnumsAsInts: c.Print.EnumInts, ProtoNames: c.Print.ProtoNames,
		Stream: model.TranscoderArray, PlainErrors: !c.ConvertStatus,
		StrictQuery: !c.IgnoreUnknown, AutoMapping: c.AutoMapping,
	}
	if t.StrictQuery {
		t.IgnoredQuery = c.Ignored
	}
	switch {
	case c.Print.Events:
		t.Stream = model.TranscoderEvents
	case c.Print.Lines:
		t.Stream = model.TranscoderLines
	}
	if err := t.Check(); err != nil {
		return fail(err)
	}
	return t, nil
}

// envoyBasicAuth is the policy of a basic_auth filter and the request header
// that gets the user's name, if any. Envoy's default realm is the request's
// URL; the proxy's realms are fixed, so host stands in.
func envoyBasicAuth(conf map[string]any, host string) (*model.BasicAuthPolicy, string, error) {
	fail := func(err error) (*model.BasicAuthPolicy, string, error) {
		return nil, "", fmt.Errorf("basic_auth: %w", err)
	}
	users, _ := conf["users"].(map[string]any)
	if err := cmp.Or(only(conf, "users", "forward_username_header", "realm"), only(users, "inline_string", "inline_bytes")); err != nil {
		return fail(err)
	}
	list, _ := users["inline_string"].(string)
	if v, ok := users["inline_bytes"].(string); ok {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return fail(fmt.Errorf("users: %w", err))
		}
		list = string(raw)
	}
	realm, _ := conf["realm"].(string)
	out := &model.BasicAuthPolicy{Realm: cmp.Or(realm, "http://"+host)}
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		name, hash, _ := strings.Cut(line, ":")
		// Envoy takes no other hash either.
		if !strings.HasPrefix(hash, "{SHA}") {
			return fail(fmt.Errorf("users: only {SHA} hashes are supported"))
		}
		out.Users = append(out.Users, model.BasicUser{Name: name, Hash: hash})
	}
	header, _ := conf["forward_username_header"].(string)
	return out, header, nil
}

// envoyValue is a header value with Envoy's %OPERATORS% as a template.
func (b *builder) envoyValue(v string) (string, error) {
	var err error
	out := logOperator.ReplaceAllStringFunc(strings.ReplaceAll(v, "$", "$$"), func(op string) string {
		if op == "%%" {
			return "%"
		}
		m := logOperator.FindStringSubmatch(op)
		t := b.logVariable(m[1], m[2])
		// The variables have neither a length limit nor a time format.
		whole := "%" + m[1] + "%"
		if m[2] != "" {
			whole = "%" + m[1] + "(" + m[2] + ")%"
		}
		if t == "" || op != whole || m[1] == "START_TIME" && m[2] != "" {
			err = fmt.Errorf("%s is not supported", op)
		}
		return t
	})
	return out, err
}

type envoyFraction struct {
	Numerator   uint32 `json:"numerator"`
	Denominator string `json:"denominator"`
}

// percent of requests f stands for; none when it is not set.
func (f *envoyFraction) percent() float64 {
	if f == nil {
		return 0
	}
	per := 100.0
	switch f.Denominator {
	case "TEN_THOUSAND":
		per = 10_000
	case "MILLION":
		per = 1_000_000
	}
	return min(float64(f.Numerator)*100/per, 100)
}

// envoyAdded is a cluster a patch adds.
type envoyAdded struct {
	targets []envoyTarget
	balance model.Algorithm
}

type envoyTarget struct {
	host   string
	port   int32
	weight uint32
	backup bool
}

// envoyCluster is a CLUSTER to add, with its name.
func envoyCluster(value map[string]any) (string, envoyAdded, error) {
	var out envoyAdded
	// How it is resolved and spoken to follows from its use.
	if err := only(value, "name", "type", "connect_timeout", "lb_policy", "http2_protocol_options",
		"typed_extension_protocol_options", "dns_lookup_family", "load_assignment"); err != nil {
		return "", out, err
	}
	var c struct {
		Name       string `json:"name"`
		Policy     string `json:"lb_policy"`
		Assignment struct {
			Endpoints []struct {
				Priority uint32 `json:"priority"`
				LB       []struct {
					Weight   *uint32 `json:"load_balancing_weight"`
					Endpoint struct {
						Address struct {
							Socket struct {
								Address string `json:"address"`
								Port    int32  `json:"port_value"`
							} `json:"socket_address"`
						} `json:"address"`
					} `json:"endpoint"`
				} `json:"lb_endpoints"`
			} `json:"endpoints"`
		} `json:"load_assignment"`
	}
	if err := decode(value, &c); err != nil {
		return "", out, err
	}
	primary := false
	for _, e := range c.Assignment.Endpoints {
		if e.Priority > 1 {
			return "", out, fmt.Errorf("a cluster's priorities can be 0 and 1, not %d", e.Priority)
		}
		for _, l := range e.LB {
			a, weight := l.Endpoint.Address.Socket, uint32(1)
			if a.Address == "" || a.Port == 0 {
				return "", out, fmt.Errorf("a cluster's endpoints need a socket_address")
			}
			if l.Weight != nil {
				weight = *l.Weight
			}
			primary = primary || e.Priority == 0
			out.targets = append(out.targets, envoyTarget{a.Address, a.Port, weight, e.Priority == 1})
		}
	}
	if c.Name == "" || !primary {
		return "", out, fmt.Errorf("a cluster needs a name and an endpoint of priority 0")
	}
	if len(out.targets) > 1 {
		switch c.Policy {
		case "", "ROUND_ROBIN":
		case "LEAST_REQUEST":
			out.balance = model.LeastConn
		case "RANDOM", "RING_HASH", "MAGLEV":
			// Only routes have a hash_policy, and no route leads to an added
			// cluster. Without a hash Envoy picks at random.
			out.balance = model.Random
		default:
			return "", out, fmt.Errorf("a cluster's lb_policy %s is not supported", c.Policy)
		}
	}
	return c.Name, out, nil
}

// envoyUpstream is the upstream of a cluster: an added one, or one of
// istiod's, such as "outbound|8081||ratelimit.default.svc.cluster.local".
func (b *builder) envoyUpstream(name string, clusters map[string]envoyAdded, ns string) (string, error) {
	c, ok := clusters[name]
	subset := ""
	if parts := strings.Split(name, "|"); !ok && len(parts) == 4 && parts[0] == "outbound" {
		port, err := strconv.ParseInt(parts[1], 10, 32)
		c, subset, ok = envoyAdded{targets: []envoyTarget{{host: parts[3], port: int32(port)}}}, parts[2], err == nil
	}
	if !ok {
		return "", fmt.Errorf("there is no cluster %s", name)
	}
	source := "EnvoyFilter cluster " + name
	first := c.targets[0]
	if key, ok := b.hostKey(first.host, ns); ok && len(c.targets) == 1 {
		sns, svc, _ := strings.Cut(key, "/")
		if b.w.services[key].entry.dynamicDNS() {
			return "", fmt.Errorf("cluster %s: only routes can send to a ServiceEntry without endpoints of its own", name)
		}
		id, problem := b.upstream([]backend{{ns: sns, name: svc, port: first.port, weight: 1, subset: subset}}, source)
		if problem != "" {
			return "", fmt.Errorf("cluster %s: %s", name, problem)
		}
		return id, nil
	}
	// Several are reached by their names, as Envoy would, Services too.
	spec := model.UpstreamSpec{Balancing: model.Balancing{Algorithm: c.balance}}
	at := string(c.balance)
	for _, t := range c.targets {
		addr := netJoin(t.host, t.port)
		spec.Targets = append(spec.Targets, model.Target{Address: addr, Weight: max(t.weight, 1), Backup: t.backup})
		at += fmt.Sprintf(" %s=%d/%t", addr, t.weight, t.backup)
	}
	u := &model.Upstream{Meta: meta(model.UpstreamKind, "envoy-"+first.host, "upstream/envoy/"+at), Spec: spec}
	if es := model.Validate(u); len(es) > 0 {
		return "", fmt.Errorf("cluster %s: %w", name, es.Err())
	}
	b.upstreams[u.ID] = u
	b.from(u.ID, source)
	return u.ID, nil
}

// envoyUpstreams are the upstreams of those names that are clusters, for a
// plugin to call, and what is wrong with the others of istiod's form.
func (b *builder) envoyUpstreams(names []string, clusters map[string]envoyAdded, ns string) (map[string]string, []string) {
	var out map[string]string
	var problems []string
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if _, ok := clusters[name]; !ok && !strings.HasPrefix(name, "outbound|") {
			continue
		}
		id, err := b.envoyUpstream(name, clusters, ns)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[name] = id
	}
	return out, problems
}

// envoyRate is one of a route's rate_limits: the entries of a descriptor.
type envoyRate []model.RateLimitEntry

func envoyRates(v any) ([]envoyRate, error) {
	var list []map[string]any
	if err := decode(v, &list); err != nil {
		return nil, fmt.Errorf("rate_limits: %w", err)
	}
	var out []envoyRate
	for _, m := range list {
		if err := only(m, "actions"); err != nil {
			return nil, fmt.Errorf("rate_limits: %w", err)
		}
		var actions []map[string]any
		if err := decode(m["actions"], &actions); err != nil {
			return nil, fmt.Errorf("rate_limits: %w", err)
		}
		var r envoyRate
		for _, a := range actions {
			e, err := envoyAction(a)
			if err != nil {
				return nil, fmt.Errorf("rate_limits: %w", err)
			}
			r = append(r, e)
		}
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out, nil
}

func envoyAction(a map[string]any) (model.RateLimitEntry, error) {
	var none model.RateLimitEntry
	if err := only(a, "request_headers", "remote_address", "generic_key"); err != nil {
		return none, err
	}
	var c struct {
		Header *struct {
			Name string `json:"header_name"`
			Key  string `json:"descriptor_key"`
			Skip bool   `json:"skip_if_absent"`
		} `json:"request_headers"`
		Remote  *struct{} `json:"remote_address"`
		Generic *struct {
			Key   string `json:"descriptor_key"`
			Value string `json:"descriptor_value"`
		} `json:"generic_key"`
	}
	if err := decode(a, &c); err != nil {
		return none, err
	}
	switch {
	case c.Header != nil:
		v := requestVariable(c.Header.Name)
		if v == "" || c.Header.Key == "" || c.Header.Skip {
			return none, fmt.Errorf("request_headers needs header_name and descriptor_key, without skip_if_absent")
		}
		return model.RateLimitEntry{Key: c.Header.Key, Value: v}, nil
	case c.Remote != nil:
		return model.RateLimitEntry{Key: "remote_address", Value: "${remote_addr}"}, nil
	case c.Generic != nil:
		if c.Generic.Value == "" || strings.Contains(c.Generic.Value, "$") {
			return none, fmt.Errorf("generic_key needs a descriptor_value without $")
		}
		return model.RateLimitEntry{Key: cmp.Or(c.Generic.Key, "generic_key"), Value: c.Generic.Value}, nil
	}
	return none, fmt.Errorf("an action is empty")
}

// envoyGlobalLimit is a ratelimit filter without its descriptors, which are
// the routes'.
func (b *builder) envoyGlobalLimit(conf map[string]any, clusters map[string]envoyAdded, ns string) (*model.GlobalRateLimitPolicy, error) {
	if err := only(conf, "domain", "timeout", "failure_mode_deny", "rate_limited_status", "rate_limit_service"); err != nil {
		return nil, fmt.Errorf("ratelimit: %w", err)
	}
	var c struct {
		Domain  string `json:"domain"`
		Timeout string `json:"timeout"`
		Deny    bool   `json:"failure_mode_deny"`
		Status  struct {
			Code uint32 `json:"code"`
		} `json:"rate_limited_status"`
		Service struct {
			GRPC struct {
				Envoy struct {
					Cluster string `json:"cluster_name"`
				} `json:"envoy_grpc"`
			} `json:"grpc_service"`
		} `json:"rate_limit_service"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, fmt.Errorf("ratelimit: %w", err)
	}
	if c.Service.GRPC.Envoy.Cluster == "" {
		return nil, fmt.Errorf("ratelimit: rate_limit_service needs envoy_grpc with a cluster_name")
	}
	r := &model.GlobalRateLimitPolicy{Domain: c.Domain, FailureModeDeny: c.Deny}
	// Envoy raises statuses below 400 to 429.
	if c.Status.Code >= 400 {
		r.Status = c.Status.Code
	}
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil || d < time.Millisecond {
			return nil, fmt.Errorf("ratelimit: timeout %q is not supported", c.Timeout)
		}
		r.Timeout = fmt.Sprintf("%dms", d.Milliseconds())
	}
	var err error
	if r.Upstream, err = b.envoyUpstream(c.Service.GRPC.Envoy.Cluster, clusters, ns); err != nil {
		return nil, fmt.Errorf("ratelimit: %w", err)
	}
	return r, nil
}

// envoyRateLimits is a local_ratelimit filter: a bucket for the site and one
// for each of its descriptors that a route's rates make. As in Envoy, a
// request takes a token from every bucket that applies to it.
func (b *builder) envoyRateLimits(conf map[string]any, rates []envoyRate) ([]*model.RateLimitPolicy, error) {
	conf = maps.Clone(conf)
	var descriptors []struct {
		Entries []model.RateLimitEntry `json:"entries"`
		Bucket  map[string]any         `json:"token_bucket"`
	}
	if err := decode(conf["descriptors"], &descriptors); err != nil {
		return nil, fmt.Errorf("descriptors: %w", err)
	}
	if own, ok := conf["rate_limits"]; ok {
		var err error
		if rates, err = envoyRates(own); err != nil {
			return nil, err
		}
	}
	if always, ok := conf["always_consume_default_token_bucket"].(bool); ok && !always && len(descriptors) > 0 {
		return nil, fmt.Errorf("always_consume_default_token_bucket: false is not supported")
	}
	for _, k := range []string{"descriptors", "rate_limits", "always_consume_default_token_bucket"} {
		delete(conf, k)
	}
	all, err := envoyRateLimit(conf)
	if err != nil || all == nil {
		return nil, err
	}
	out := []*model.RateLimitPolicy{all}
	for i, d := range descriptors {
		if len(d.Entries) == 0 || d.Bucket == nil {
			return nil, fmt.Errorf("descriptors[%d] needs entries and a token_bucket", i)
		}
		conf["token_bucket"] = d.Bucket
		for _, r := range rates {
			key := b.envoyDescriptorKey(r, d.Entries)
			if key == "" {
				continue
			}
			l, err := envoyRateLimit(conf)
			if err != nil {
				return nil, fmt.Errorf("descriptors[%d]: %w", i, err)
			}
			l.Key = key
			out = append(out, l)
		}
	}
	return out, nil
}

// envoyDescriptorKey is a key that is empty unless r makes the descriptor
// want; "" when it never does. An entry wanted without a value takes any,
// each with a bucket of its own.
func (b *builder) envoyDescriptorKey(r envoyRate, want []model.RateLimitEntry) string {
	if len(r) != len(want) {
		return ""
	}
	var each, values, yes string
	for i, w := range want {
		if r[i].Key != w.Key {
			return ""
		}
		re := "^" + regexp.QuoteMeta(w.Value) + "$"
		if w.Value == "" {
			re = "."
			values += "/" + r[i].Value
		}
		each += b.logLookup(r[i].Value, model.MapTable{Entries: []model.MapEntry{{Match: model.MapRegex, Key: re, Value: "1"}}, Default: "0"})
		yes += "1"
	}
	return b.logLookup(each, model.MapTable{Entries: []model.MapEntry{{Key: yes, Value: "all" + values}}})
}

// envoyRateLimit is a bucket of a local_ratelimit filter. Nil when the
// filter is not enabled, which is its default.
func envoyRateLimit(conf map[string]any) (*model.RateLimitPolicy, error) {
	if err := only(conf, "stat_prefix", "token_bucket", "filter_enabled", "filter_enforced", "status"); err != nil {
		return nil, err
	}
	type runtime struct {
		Default *envoyFraction `json:"default_value"`
	}
	var c struct {
		Bucket *struct {
			Max      uint32  `json:"max_tokens"`
			PerFill  *uint32 `json:"tokens_per_fill"`
			Interval string  `json:"fill_interval"`
		} `json:"token_bucket"`
		Enabled  runtime `json:"filter_enabled"`
		Enforced runtime `json:"filter_enforced"`
		Status   struct {
			Code any `json:"code"`
		} `json:"status"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	on, enforced := c.Enabled.Default.percent(), c.Enforced.Default.percent()
	if c.Bucket == nil || on == 0 {
		return nil, nil
	}
	if on != 100 || enforced != 0 && enforced != 100 {
		return nil, fmt.Errorf("filter_enabled and filter_enforced are only supported for all requests or none")
	}
	every, err := time.ParseDuration(c.Bucket.Interval)
	if err != nil || every <= 0 {
		return nil, fmt.Errorf("fill_interval %q is not a duration", c.Bucket.Interval)
	}
	if c.Bucket.Max == 0 {
		return nil, fmt.Errorf("max_tokens must not be 0")
	}
	fill := uint32(1)
	if c.Bucket.PerFill != nil {
		fill = *c.Bucket.PerFill
	}
	r := &model.RateLimitPolicy{Key: "all", Burst: c.Bucket.Max - 1, NoDelay: true, Status: 429, DryRun: enforced == 0}
	// Whole requests per second or minute are what a rate can be.
	perSecond := float64(fill) / every.Seconds()
	switch perMinute := perSecond * 60; {
	case perSecond >= 1 && perSecond == float64(uint32(perSecond)):
		r.Rate = fmt.Sprintf("%dr/s", uint32(perSecond))
	case perMinute >= 1 && perMinute == float64(uint32(perMinute)):
		r.Rate = fmt.Sprintf("%dr/m", uint32(perMinute))
	default:
		return nil, fmt.Errorf("%d tokens every %s is no whole number per second or minute", fill, c.Bucket.Interval)
	}
	switch code := c.Status.Code.(type) {
	case nil:
	case float64:
		// Envoy raises statuses below 400 to 429.
		if code >= 400 {
			r.Status = uint32(code)
		}
	default:
		return nil, fmt.Errorf("status.code must be a number")
	}
	return r, nil
}

// envoyFault is a fault filter; nil when it does nothing.
func envoyFault(conf map[string]any) (*model.Fault, error) {
	if err := only(conf, "delay", "abort"); err != nil {
		return nil, fmt.Errorf("fault: %w", err)
	}
	for _, k := range []string{"delay", "abort"} {
		m, _ := conf[k].(map[string]any)
		if err := only(m, "fixed_delay", "http_status", "percentage"); err != nil {
			return nil, fmt.Errorf("fault %s: %w", k, err)
		}
	}
	var c struct {
		Delay *struct {
			Fixed   string         `json:"fixed_delay"`
			Percent *envoyFraction `json:"percentage"`
		} `json:"delay"`
		Abort *struct {
			Status  uint32         `json:"http_status"`
			Percent *envoyFraction `json:"percentage"`
		} `json:"abort"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, fmt.Errorf("fault: %w", err)
	}
	percent := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) + "%" }
	var out model.Fault
	if d := c.Delay; d != nil && d.Percent.percent() > 0 {
		if v, err := time.ParseDuration(d.Fixed); err != nil || v <= 0 {
			return nil, fmt.Errorf("fault delay needs fixed_delay")
		}
		out.Delay = &model.FaultDelay{Duration: d.Fixed, Percent: percent(d.Percent.percent())}
	}
	if a := c.Abort; a != nil && a.Percent.percent() > 0 {
		if a.Status < 400 || a.Status > 599 {
			return nil, fmt.Errorf("fault abort needs an http_status of 400 to 599")
		}
		out.Abort = &model.FaultAbort{Status: a.Status, Percent: percent(a.Percent.percent())}
	}
	if out.Delay == nil && out.Abort == nil {
		return nil, nil
	}
	return &out, nil
}

// envoyMetadata adds a route's metadata v to out. As in a merge of protobuf
// maps, what it has for a filter replaces what was there.
func envoyMetadata(v any, out map[string]map[string]any) error {
	m, _ := v.(map[string]any)
	if err := only(m, "filterMetadata", "filter_metadata"); err != nil {
		return fmt.Errorf("metadata: %w", err)
	}
	for _, k := range []string{"filterMetadata", "filter_metadata"} {
		var filters map[string]map[string]any
		if err := decode(m[k], &filters); err != nil {
			return fmt.Errorf("metadata: %w", err)
		}
		maps.Copy(out, filters)
	}
	return nil
}

// luaPolicy runs a script in the module sha. It gets the bodies it names.
func luaPolicy(sha, code string, upstreams map[string]string) *model.WasmPolicy {
	body := strings.Contains(code, "body")
	return &model.WasmPolicy{
		Module: sha, Configuration: code, FailLate: true, Upstreams: upstreams,
		RequestBody: body && strings.Contains(code, "envoy_on_request"), ResponseBody: body && strings.Contains(code, "envoy_on_response"),
	}
}

// envoyLua is the script of a Lua filter with the strings in it, among which
// are the clusters it calls. One that does not compile is left out: Envoy
// would refuse it too.
func envoyLua(conf map[string]any) (string, []string, error) {
	if err := only(conf, "inline_code", "default_source_code", "stat_prefix"); err != nil {
		return "", nil, fmt.Errorf("lua: %w", err)
	}
	var c struct {
		Inline  string `json:"inline_code"`
		Default struct {
			Inline string `json:"inline_string"`
			Bytes  []byte `json:"inline_bytes"`
		} `json:"default_source_code"`
	}
	if err := decode(conf, &c); err != nil {
		return "", nil, fmt.Errorf("lua: %w", err)
	}
	code := cmp.Or(c.Default.Inline, string(c.Default.Bytes), c.Inline)
	if code == "" {
		if len(conf) > 0 && conf["default_source_code"] != nil {
			return "", nil, fmt.Errorf("lua: default_source_code is only supported inline")
		}
		return "", nil, nil
	}
	var proto *lua.FunctionProto
	tree, err := parse.Parse(strings.NewReader(code), "script")
	if err == nil {
		proto, err = lua.Compile(tree, "script")
	}
	if err != nil {
		return "", nil, fmt.Errorf("lua: %w", err)
	}
	var names []string
	var walk func(*lua.FunctionProto)
	walk = func(p *lua.FunctionProto) {
		for _, c := range p.Constants {
			if s, ok := c.(lua.LString); ok {
				names = append(names, string(s))
			}
		}
		for _, f := range p.FunctionPrototypes {
			walk(f)
		}
	}
	walk(proto)
	return code, names, nil
}

// envoyMatchers are the strings of matchers, which must be exact.
type envoyMatchers struct {
	Patterns []map[string]any `json:"patterns"`
}

func (m *envoyMatchers) exact(what string) ([]string, error) {
	if m == nil {
		return nil, nil
	}
	return exactStrings(m.Patterns, what)
}

func exactStrings(patterns []map[string]any, what string) ([]string, error) {
	var out []string
	for _, p := range patterns {
		v, _ := p["exact"].(string)
		if err := only(p, "exact", "ignore_case"); err != nil || v == "" {
			return nil, fmt.Errorf("%s takes exact matches only", what)
		}
		out = append(out, v)
	}
	return out, nil
}

// envoyExtAuthz is the forwardAuth policy of an ext_authz filter.
func (b *builder) envoyExtAuthz(conf map[string]any, clusters map[string]envoyAdded, ns string) (*model.ForwardAuthPolicy, error) {
	fail := func(err error) (*model.ForwardAuthPolicy, error) { return nil, fmt.Errorf("ext_authz: %w", err) }
	if err := only(conf, "grpc_service", "http_service", "transport_api_version", "failure_mode_allow", "with_request_body",
		"allowed_headers", "stat_prefix", "clear_route_cache", "status_on_error"); err != nil {
		return fail(err)
	}
	for field, names := range map[string][]string{
		"grpc_service":      {"envoy_grpc", "timeout"},
		"http_service":      {"server_uri", "path_prefix", "authorization_request", "authorization_response"},
		"with_request_body": {"max_request_bytes", "pack_as_bytes"},
	} {
		m, _ := conf[field].(map[string]any)
		if err := only(m, names...); err != nil {
			return fail(fmt.Errorf("%s: %w", field, err))
		}
	}
	if h, ok := conf["http_service"].(map[string]any); ok {
		req, _ := h["authorization_request"].(map[string]any)
		resp, _ := h["authorization_response"].(map[string]any)
		if err := cmp.Or(only(req, "allowed_headers"), only(resp, "allowed_upstream_headers")); err != nil {
			return fail(fmt.Errorf("http_service: %w", err))
		}
	}
	var c struct {
		GRPC *struct {
			Timeout string `json:"timeout"`
			Envoy   struct {
				Cluster string `json:"cluster_name"`
			} `json:"envoy_grpc"`
		} `json:"grpc_service"`
		HTTP *struct {
			Server struct {
				Cluster string `json:"cluster"`
				Timeout string `json:"timeout"`
			} `json:"server_uri"`
			Prefix  string `json:"path_prefix"`
			Request struct {
				Allowed *envoyMatchers `json:"allowed_headers"`
			} `json:"authorization_request"`
			Response struct {
				Upstream *envoyMatchers `json:"allowed_upstream_headers"`
			} `json:"authorization_response"`
		} `json:"http_service"`
		Open    bool           `json:"failure_mode_allow"`
		Status  envoyStatus    `json:"status_on_error"`
		Allowed *envoyMatchers `json:"allowed_headers"`
		Body    *struct {
			Max uint32 `json:"max_request_bytes"`
		} `json:"with_request_body"`
	}
	if err := decode(conf, &c); err != nil {
		return fail(err)
	}
	if (c.GRPC == nil) == (c.HTTP == nil) {
		return fail(fmt.Errorf("one of grpc_service and http_service is needed"))
	}
	status, err := c.Status.code()
	if err != nil {
		return fail(err)
	}
	// Envoy's default is 403.
	f := &model.ForwardAuthPolicy{FailureModeAllow: c.Open, StatusOnError: cmp.Or(status, 403)}
	var cluster, timeout string
	allowed := c.Allowed
	if c.GRPC != nil {
		f.GRPC, cluster, timeout = true, c.GRPC.Envoy.Cluster, c.GRPC.Timeout
		f.LimitHeaders = allowed != nil
	} else {
		cluster, timeout = c.HTTP.Server.Cluster, c.HTTP.Server.Timeout
		f.LimitHeaders, f.Original, f.PassDenial = true, true, true
		// The prefix may hold "$", which would start a variable.
		f.URI = strings.ReplaceAll(c.HTTP.Prefix, "$", "%24") + "$request_uri"
		if allowed == nil {
			allowed = c.HTTP.Request.Allowed
		}
		if f.CopyHeaders, err = c.HTTP.Response.Upstream.exact("allowed_upstream_headers"); err != nil {
			return fail(err)
		}
		for _, h := range f.CopyHeaders {
			if slices.Contains(authControlHeaders, strings.ToLower(h)) {
				return fail(fmt.Errorf("allowed_upstream_headers must not have %q", h))
			}
		}
	}
	if f.RequestHeaders, err = allowed.exact("allowed_headers"); err != nil {
		return fail(err)
	}
	if c.Body != nil {
		if c.Body.Max == 0 {
			return fail(fmt.Errorf("with_request_body needs max_request_bytes"))
		}
		f.MaxBody = strconv.FormatUint(uint64(c.Body.Max), 10)
	}
	// Envoy's default is 200ms.
	d, err := time.ParseDuration(cmp.Or(timeout, "200ms"))
	if err != nil || d < time.Millisecond {
		return fail(fmt.Errorf("timeout %q is not supported", timeout))
	}
	f.Timeout = fmt.Sprintf("%dms", d.Milliseconds())
	if cluster == "" {
		return fail(fmt.Errorf("the service needs a cluster"))
	}
	if f.Upstream, err = b.envoyUpstream(cluster, clusters, ns); err != nil {
		return fail(err)
	}
	return f, nil
}

// envoyCompressor is the compression policy of a compressor filter, added to
// prev, that of the filters before it.
func envoyCompressor(conf map[string]any, prev *model.CompressionPolicy) (*model.CompressionPolicy, error) {
	fail := func(err error) (*model.CompressionPolicy, error) { return nil, fmt.Errorf("compressor: %w", err) }
	resp, _ := conf["response_direction_config"].(map[string]any)
	common, _ := resp["common_config"].(map[string]any)
	lib, _ := conf["compressor_library"].(map[string]any)
	if err := cmp.Or(only(conf, "compressor_library", "response_direction_config"), only(resp, "common_config"),
		only(common, "min_content_length", "content_type")); err != nil {
		return fail(err)
	}
	var c struct {
		Min   *uint32  `json:"min_content_length"`
		Types []string `json:"content_type"`
	}
	if err := decode(common, &c); err != nil {
		return fail(err)
	}
	// Envoy's defaults.
	out := &model.CompressionPolicy{MinLength: "30", Types: c.Types, Vary: true, Proxied: []string{"any"}, HTTP10: true}
	if c.Min != nil {
		out.MinLength = strconv.FormatUint(uint64(*c.Min), 10)
	}
	if len(c.Types) == 0 {
		out.Types = []string{"application/javascript", "application/json", "application/xhtml+xml", "image/svg+xml", "text/css", "text/plain", "text/xml"}
	}
	if prev != nil {
		if prev.MinLength != out.MinLength || !slices.Equal(prev.Types, out.Types) {
			return fail(fmt.Errorf("several compressors need the same min_content_length and content_type"))
		}
		next := *prev
		next.Encodings = slices.Clone(prev.Encodings)
		out = &next
	}
	typ, l := typedConfig(lib["typed_config"])
	encoding := ""
	switch typ {
	case "envoy.extensions.compression.gzip.compressor.v3.Gzip":
		// Memory and window sizes change no result but the size.
		encoding, out.GzipLevel = "gzip", 6
		switch level, _ := l["compression_level"].(string); level {
		case "", "DEFAULT_COMPRESSION":
		case "BEST_SPEED":
			out.GzipLevel = 1
		case "BEST_COMPRESSION":
			out.GzipLevel = 9
		default:
			n, err := strconv.ParseUint(strings.TrimPrefix(level, "COMPRESSION_LEVEL_"), 10, 32)
			if err != nil {
				return fail(fmt.Errorf("compression_level %s is not supported", level))
			}
			out.GzipLevel = uint32(n)
		}
	case "envoy.extensions.compression.brotli.compressor.v3.Brotli":
		b := struct {
			Quality uint32 `json:"quality"`
		}{3}
		if err := decode(l, &b); err != nil {
			return fail(err)
		}
		encoding, out.BrotliLevel = "br", &b.Quality
	case "envoy.extensions.compression.zstd.compressor.v3.Zstd":
		z := struct {
			Level uint32 `json:"compression_level"`
		}{3}
		if err := decode(l, &z); err != nil {
			return fail(err)
		}
		encoding, out.ZstdLevel = "zstd", z.Level
	default:
		return fail(fmt.Errorf("compressor_library %q is not supported", typ))
	}
	if slices.Contains(out.Encodings, encoding) {
		return fail(fmt.Errorf("a second %s compressor is not supported", encoding))
	}
	out.Encodings = append(out.Encodings, encoding)
	return out, nil
}

// envoyDecompressor is the decoder of a decompressor filter, nil when it is
// off in both directions.
func envoyDecompressor(conf map[string]any) (*model.Decoder, error) {
	fail := func(err error) (*model.Decoder, error) { return nil, fmt.Errorf("decompressor: %w", err) }
	lib, _ := conf["decompressor_library"].(map[string]any)
	req, _ := conf["request_direction_config"].(map[string]any)
	resp, _ := conf["response_direction_config"].(map[string]any)
	if err := cmp.Or(only(conf, "decompressor_library", "request_direction_config", "response_direction_config"),
		only(req, "common_config", "advertise_accept_encoding"), only(resp, "common_config")); err != nil {
		return fail(err)
	}
	type direction struct {
		Common struct {
			Enabled struct {
				Default *bool `json:"default_value"`
			} `json:"enabled"`
			Ignore bool `json:"ignore_no_transform_header"`
		} `json:"common_config"`
		Advertise *bool `json:"advertise_accept_encoding"`
	}
	var in, out direction
	if err := cmp.Or(decode(req, &in), decode(resp, &out)); err != nil {
		return fail(err)
	}
	// Everything is on by default.
	on := func(b *bool) bool { return b == nil || *b }
	d := &model.Decoder{Request: on(in.Common.Enabled.Default), Response: on(out.Common.Enabled.Default)}
	d.RequestNoTransform = d.Request && in.Common.Ignore
	d.ResponseNoTransform = d.Response && out.Common.Ignore
	d.Advertise = d.Response && on(in.Advertise)

	typ, l := typedConfig(lib["typed_config"])
	// Window and chunk sizes change no result. The ratio is Envoy's default,
	// which only gzip can change.
	var err error
	d.MaxRatio = 100
	switch typ {
	case "envoy.extensions.compression.gzip.decompressor.v3.Gzip":
		d.Encoding, err = "gzip", only(l, "window_bits", "chunk_size", "max_inflate_ratio")
		if v, ok := l["max_inflate_ratio"]; ok && err == nil {
			if err = decode(v, &d.MaxRatio); err == nil && d.MaxRatio == 0 {
				err = fmt.Errorf("max_inflate_ratio must be positive")
			}
		}
	case "envoy.extensions.compression.brotli.decompressor.v3.Brotli":
		d.Encoding, err = "br", only(l, "disable_ring_buffer_reallocation", "chunk_size")
	case "envoy.extensions.compression.zstd.decompressor.v3.Zstd":
		d.Encoding, err = "zstd", only(l, "chunk_size")
	default:
		err = fmt.Errorf("decompressor_library %q is not supported", typ)
	}
	if err != nil {
		return fail(err)
	}
	if !d.Request && !d.Response {
		return nil, nil
	}
	return d, nil
}

// envoyCORS is a route's CorsPolicy.
func envoyCORS(conf map[string]any) (*model.CORSPolicy, error) {
	fail := func(err error) (*model.CORSPolicy, error) { return nil, fmt.Errorf("cors: %w", err) }
	if err := only(conf, "allow_origin_string_match", "allow_methods", "allow_headers", "expose_headers", "max_age", "allow_credentials"); err != nil {
		return fail(err)
	}
	var c struct {
		Origins     []map[string]any `json:"allow_origin_string_match"`
		Methods     string           `json:"allow_methods"`
		Headers     string           `json:"allow_headers"`
		Expose      string           `json:"expose_headers"`
		MaxAge      string           `json:"max_age"`
		Credentials bool             `json:"allow_credentials"`
	}
	if err := decode(conf, &c); err != nil {
		return fail(err)
	}
	origins, err := exactStrings(c.Origins, "allow_origin_string_match")
	if err != nil {
		return fail(err)
	}
	list := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	out := &model.CORSPolicy{AllowOrigins: origins, AllowMethods: list(c.Methods), AllowHeaders: list(c.Headers),
		ExposeHeaders: list(c.Expose), AllowCredentials: c.Credentials}
	if c.MaxAge != "" {
		n, err := strconv.ParseUint(c.MaxAge, 10, 31)
		if err != nil {
			return fail(fmt.Errorf("max_age %q is not supported", c.MaxAge))
		}
		out.MaxAge = fmt.Sprintf("%ds", n)
	}
	return out, nil
}
