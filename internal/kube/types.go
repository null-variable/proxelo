package kube

import (
	"slices"
	"time"
)

// The fields of the Kubernetes objects the controller reads, as the API
// server returns them in JSON.

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
}

type node struct {
	Metadata objectMeta `json:"metadata"`
}

// key is "namespace/name".
func (m objectMeta) key() string { return m.Namespace + "/" + m.Name }

type condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	ObservedGeneration int64     `json:"observedGeneration,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

type ingressClass struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Controller string `json:"controller"`
	} `json:"spec"`
}

type ingress struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		IngressClassName *string         `json:"ingressClassName,omitempty"`
		DefaultBackend   *ingressBackend `json:"defaultBackend,omitempty"`
		TLS              []struct {
			Hosts      []string `json:"hosts,omitempty"`
			SecretName string   `json:"secretName,omitempty"`
		} `json:"tls,omitempty"`
		Rules []struct {
			Host string `json:"host,omitempty"`
			HTTP *struct {
				Paths []struct {
					Path     string         `json:"path,omitempty"`
					PathType string         `json:"pathType,omitempty"`
					Backend  ingressBackend `json:"backend"`
				} `json:"paths"`
			} `json:"http,omitempty"`
		} `json:"rules,omitempty"`
	} `json:"spec"`
	Status struct {
		LoadBalancer loadBalancerStatus `json:"loadBalancer"`
	} `json:"status"`
}

type ingressBackend struct {
	Service *struct {
		Name string `json:"name"`
		Port struct {
			Name   string `json:"name,omitempty"`
			Number int32  `json:"number,omitempty"`
		} `json:"port"`
	} `json:"service,omitempty"`
	Resource *struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"resource,omitempty"`
}

type loadBalancerStatus struct {
	Ingress []lbIngress `json:"ingress,omitempty"`
}

type lbIngress struct {
	IP       string `json:"ip,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type servicePort struct {
	Name        string `json:"name,omitempty"`
	Port        int32  `json:"port"`
	Protocol    string `json:"protocol,omitempty"`
	AppProtocol string `json:"appProtocol,omitempty"`
}

type service struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Type      string `json:"type,omitempty"`
		ClusterIP string `json:"clusterIP,omitempty"`
		// One per IP family, ClusterIP first.
		ClusterIPs []string `json:"clusterIPs,omitempty"`
		// The address asked of the load balancer.
		LoadBalancerIP string `json:"loadBalancerIP,omitempty"`
		ExternalName   string `json:"externalName,omitempty"`
		// PreferClose (PreferSameZone) sends to endpoints in the same zone.
		TrafficDistribution string        `json:"trafficDistribution,omitempty"`
		Ports               []servicePort `json:"ports,omitempty"`
	} `json:"spec"`
	Status struct {
		LoadBalancer loadBalancerStatus `json:"loadBalancer"`
	} `json:"status"`
	// entry is set for a host of a ServiceEntry.
	entry *entryHost
}

type secret struct {
	Metadata objectMeta        `json:"metadata"`
	Type     string            `json:"type"`
	Data     map[string][]byte `json:"data"`
}

type namespace struct {
	Metadata objectMeta `json:"metadata"`
}

type gatewayClass struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ControllerName string `json:"controllerName"`
	} `json:"spec"`
	Status struct {
		Conditions []condition `json:"conditions,omitempty"`
	} `json:"status"`
}

type gateway struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		GatewayClassName string            `json:"gatewayClassName"`
		Listeners        []gatewayListener `json:"listeners"`
		Addresses        []struct {
			Type        *string `json:"type,omitempty"`
			Value       string  `json:"value,omitempty"`
			Routability string  `json:"routability,omitempty"`
		} `json:"addresses,omitempty"`
		// Labels and annotations for what runs the Gateway.
		Infrastructure *struct {
			Labels        map[string]string `json:"labels,omitempty"`
			Annotations   map[string]string `json:"annotations,omitempty"`
			ParametersRef *struct {
				Group string `json:"group"`
				Kind  string `json:"kind"`
				Name  string `json:"name"`
			} `json:"parametersRef,omitempty"`
		} `json:"infrastructure,omitempty"`
		TLS *gatewayTLS `json:"tls,omitempty"`
		// Whose ListenerSets may add listeners; none by default.
		AllowedListeners *struct {
			Namespaces *fromNamespaces `json:"namespaces,omitempty"`
		} `json:"allowedListeners,omitempty"`
	} `json:"spec"`
	Status gatewayStatus `json:"status"`
}

type gatewayListener struct {
	Name     string  `json:"name"`
	Hostname *string `json:"hostname,omitempty"`
	Port     int32   `json:"port"`
	Protocol string  `json:"protocol"`
	TLS      *struct {
		Mode            string      `json:"mode,omitempty"`
		CertificateRefs []objectRef `json:"certificateRefs,omitempty"`
	} `json:"tls,omitempty"`
	AllowedRoutes *struct {
		Namespaces *fromNamespaces `json:"namespaces,omitempty"`
		Kinds      []struct {
			Group *string `json:"group,omitempty"`
			Kind  string  `json:"kind"`
		} `json:"kinds,omitempty"`
	} `json:"allowedRoutes,omitempty"`
	// Filters run before a route is chosen.
	Filters *struct {
		Requests []httpFilter `json:"requests,omitempty"`
	} `json:"filters,omitempty"`
}

// fromNamespaces are the namespaces a listener takes routes from.
type fromNamespaces struct {
	From     string         `json:"from,omitempty"`
	Selector *labelSelector `json:"selector,omitempty"`
}

type labelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels,omitempty"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values,omitempty"`
	} `json:"matchExpressions,omitempty"`
}

// matches reports whether every requirement holds for labels. No selector
// matches nothing, an empty one everything.
func (s *labelSelector) matches(labels map[string]string) bool {
	if s == nil {
		return false
	}
	for k, v := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		v, has := labels[e.Key]
		ok := false
		switch e.Operator {
		case "In":
			ok = has && slices.Contains(e.Values, v)
		case "NotIn":
			ok = !has || !slices.Contains(e.Values, v)
		case "Exists":
			ok = has
		case "DoesNotExist":
			ok = !has
		}
		if !ok {
			return false
		}
	}
	return true
}

type objectRef struct {
	Group     *string `json:"group,omitempty"`
	Kind      *string `json:"kind,omitempty"`
	Name      string  `json:"name"`
	Namespace *string `json:"namespace,omitempty"`
}

type gatewayStatus struct {
	Addresses            []gatewayAddress `json:"addresses,omitempty"`
	Conditions           []condition      `json:"conditions,omitempty"`
	Listeners            []listenerStatus `json:"listeners,omitempty"`
	AttachedListenerSets *int32           `json:"attachedListenerSets,omitempty"`
}

type gatewayAddress struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	// Routability is written only where the Gateway asks for one, as CRDs
	// of the standard channel do not have the field.
	Routability string `json:"routability,omitempty"`
}

type listenerStatus struct {
	Name           string           `json:"name"`
	SupportedKinds []routeGroupKind `json:"supportedKinds"`
	AttachedRoutes int32            `json:"attachedRoutes"`
	Conditions     []condition      `json:"conditions"`
}

type routeGroupKind struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
}

type httpRoute struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ParentRefs []parentRef     `json:"parentRefs,omitempty"`
		Hostnames  []string        `json:"hostnames,omitempty"`
		Rules      []httpRouteRule `json:"rules,omitempty"`
	} `json:"spec"`
	Status routeStatus `json:"status"`
}

type parentRef struct {
	Group       *string `json:"group,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	Namespace   *string `json:"namespace,omitempty"`
	Name        string  `json:"name"`
	SectionName *string `json:"sectionName,omitempty"`
	Port        *int32  `json:"port,omitempty"`
}

type routeParentStatus struct {
	ParentRef      parentRef   `json:"parentRef"`
	ControllerName string      `json:"controllerName"`
	Conditions     []condition `json:"conditions"`
}

type httpRouteRule struct {
	Matches     []httpRouteMatch `json:"matches,omitempty"`
	Filters     []httpFilter     `json:"filters,omitempty"`
	BackendRefs []httpBackendRef `json:"backendRefs,omitempty"`
	Timeouts    *struct {
		Request        *string `json:"request,omitempty"`
		BackendRequest *string `json:"backendRequest,omitempty"`
	} `json:"timeouts,omitempty"`
	Retry *httpRouteRetry `json:"retry,omitempty"`
}

// httpRouteRetry is the experimental rules[].retry.
type httpRouteRetry struct {
	Codes    []int   `json:"codes,omitempty"`
	Attempts *int    `json:"attempts,omitempty"`
	Backoff  *string `json:"backoff,omitempty"`
}

// httpBackendRef is a backendRef with filters of its own, applied to the
// requests sent to it.
type httpBackendRef struct {
	backendRef
	Filters []httpFilter `json:"filters,omitempty"`
}

type httpRouteMatch struct {
	Path *struct {
		Type  *string `json:"type,omitempty"`
		Value *string `json:"value,omitempty"`
	} `json:"path,omitempty"`
	Headers     []valueMatch `json:"headers,omitempty"`
	QueryParams []valueMatch `json:"queryParams,omitempty"`
	Method      *string      `json:"method,omitempty"`
}

type valueMatch struct {
	Type  *string `json:"type,omitempty"`
	Name  string  `json:"name"`
	Value string  `json:"value"`
}

type headerModifier struct {
	Set    []nameValue `json:"set,omitempty"`
	Add    []nameValue `json:"add,omitempty"`
	Remove []string    `json:"remove,omitempty"`
}

type nameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type pathModifier struct {
	Type               string  `json:"type"`
	ReplaceFullPath    *string `json:"replaceFullPath,omitempty"`
	ReplacePrefixMatch *string `json:"replacePrefixMatch,omitempty"`
}

type httpFilter struct {
	Type                   string          `json:"type"`
	RequestHeaderModifier  *headerModifier `json:"requestHeaderModifier,omitempty"`
	ResponseHeaderModifier *headerModifier `json:"responseHeaderModifier,omitempty"`
	RequestRedirect        *struct {
		Scheme     *string       `json:"scheme,omitempty"`
		Hostname   *string       `json:"hostname,omitempty"`
		Path       *pathModifier `json:"path,omitempty"`
		Port       *int32        `json:"port,omitempty"`
		StatusCode *int          `json:"statusCode,omitempty"`
	} `json:"requestRedirect,omitempty"`
	URLRewrite *struct {
		Hostname *string       `json:"hostname,omitempty"`
		Path     *pathModifier `json:"path,omitempty"`
	} `json:"urlRewrite,omitempty"`
	CORS          *corsFilter    `json:"cors,omitempty"`
	ExternalAuth  *externalAuth  `json:"externalAuth,omitempty"`
	RequestMirror *requestMirror `json:"requestMirror,omitempty"`
}

type corsFilter struct {
	AllowOrigins     []string `json:"allowOrigins,omitempty"`
	AllowMethods     []string `json:"allowMethods,omitempty"`
	AllowHeaders     []string `json:"allowHeaders,omitempty"`
	ExposeHeaders    []string `json:"exposeHeaders,omitempty"`
	AllowCredentials *bool    `json:"allowCredentials,omitempty"`
	MaxAge           int32    `json:"maxAge,omitempty"`
}

type requestMirror struct {
	BackendRef backendRef      `json:"backendRef"`
	Percent    *int32          `json:"percent,omitempty"`
	Fraction   *mirrorFraction `json:"fraction,omitempty"`
}

type mirrorFraction struct {
	Numerator   int32  `json:"numerator"`
	Denominator *int32 `json:"denominator,omitempty"`
}

type externalAuth struct {
	Protocol   string     `json:"protocol"`
	BackendRef backendRef `json:"backendRef"`
	GRPC       *struct {
		AllowedHeaders []string `json:"allowedHeaders,omitempty"`
	} `json:"grpc,omitempty"`
	HTTP *struct {
		Path                   string   `json:"path,omitempty"`
		AllowedHeaders         []string `json:"allowedHeaders,omitempty"`
		AllowedResponseHeaders []string `json:"allowedResponseHeaders,omitempty"`
	} `json:"http,omitempty"`
	ForwardBody *struct {
		MaxSize int32 `json:"maxSize,omitempty"`
	} `json:"forwardBody,omitempty"`
}

type referenceGrant struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		From []struct {
			Group     string `json:"group"`
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
		} `json:"from"`
		To []struct {
			Group string  `json:"group"`
			Kind  string  `json:"kind"`
			Name  *string `json:"name,omitempty"`
		} `json:"to"`
	} `json:"spec"`
}

type grpcRoute struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ParentRefs []parentRef `json:"parentRefs,omitempty"`
		Hostnames  []string    `json:"hostnames,omitempty"`
		Rules      []grpcRule  `json:"rules,omitempty"`
	} `json:"spec"`
	Status routeStatus `json:"status"`
}

type grpcRule struct {
	Matches []struct {
		Method *struct {
			Type    *string `json:"type,omitempty"`
			Service *string `json:"service,omitempty"`
			Method  *string `json:"method,omitempty"`
		} `json:"method,omitempty"`
		Headers []valueMatch `json:"headers,omitempty"`
	} `json:"matches,omitempty"`
	Filters     []httpFilter `json:"filters,omitempty"`
	BackendRefs []backendRef `json:"backendRefs,omitempty"`
}

// l4Route is a TLSRoute, TCPRoute or UDPRoute: hostnames only on TLSRoute.
type l4Route struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ParentRefs []parentRef `json:"parentRefs,omitempty"`
		Hostnames  []string    `json:"hostnames,omitempty"`
		Rules      []l4Rule    `json:"rules,omitempty"`
	} `json:"spec"`
	Status routeStatus `json:"status"`
}

type l4Rule struct {
	BackendRefs []backendRef `json:"backendRefs,omitempty"`
}

type backendRef struct {
	objectRef
	Port   *int32 `json:"port,omitempty"`
	Weight *int32 `json:"weight,omitempty"`
	// podLabels ("key=value") are those of a DestinationRule's subset: only
	// pods with every one of them are sent to.
	podLabels []string
	// subset is the name of that subset, whose trafficPolicy applies.
	subset string
}

type routeStatus struct {
	Parents []routeParentStatus `json:"parents,omitempty"`
}

// deployment is what the controller reads of a Gateway's proxy Deployment.
type deployment struct {
	Metadata objectMeta `json:"metadata"`
	Status   struct {
		AvailableReplicas int32 `json:"availableReplicas"`
	} `json:"status"`
}

// labeled is any object read for its metadata alone.
type labeled struct {
	Metadata objectMeta `json:"metadata"`
}
