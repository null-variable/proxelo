#!/bin/sh
# Runs the Gateway API conformance suite against a cluster where the chart
# is installed with kubernetes.gatewayClass.create=true,
# kubernetes.gatewayProxies.enabled=true (proxies per Gateway, whose
# Services forward the listener ports) and the Gateway API experimental
# CRDs of the same version, writing the report to docs/conformance. With
# serviceType ClusterIP the suite must reach cluster IPs, as on OrbStack or
# kind with a route. GatewayStaticAddresses needs an IP the Gateway's
# Service can take and one it cannot: with ClusterIP Services, a free and an
# out-of-range address of the cluster's Service CIDR (kubectl get
# servicecidr).
#
#   USABLE_ADDRESS=192.168.194.250 UNUSABLE_ADDRESS=10.250.0.1 [RELEASE=v0.1.10] \
#     test/gateway-api/run.sh [gateway-api version]
set -eu
version=${1:-v1.7.1}
: "${USABLE_ADDRESS:?a free IP address of the Service CIDR}" "${UNUSABLE_ADDRESS:?an IP address outside it}"
root=$(cd "$(dirname "$0")/../.." && pwd)
# RELEASE names the installed chart's release when the tree is past it.
release=${RELEASE:-$(git -C "$root" describe --tags --always)}
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
git clone -q --depth 1 -b "$version" https://github.com/kubernetes-sigs/gateway-api "$src"
cd "$src/conformance"
go test . -run TestConformance -timeout 90m -count=1 -args \
  --gateway-class=proxelo \
  --conformance-profiles=GATEWAY-HTTP,GATEWAY-GRPC,GATEWAY-TLS,GATEWAY-TCP,GATEWAY-UDP \
  --supported-features=Gateway,GatewayInfrastructure,GatewayStaticAddresses,GatewayAddressEmpty,HTTPRoute,ReferenceGrant,GRPCRoute,TLSRoute,TLSRouteModeTerminate,TLSRouteModeMixed,TCPRoute,UDPRoute,GatewayPort8080,HTTPRouteDestinationPortMatching,GatewayHTTPListenerIsolation,HTTPRouteQueryParamMatching,HTTPRouteMethodMatching,HTTPRouteResponseHeaderModification,HTTPRoutePortRedirect,HTTPRouteSchemeRedirect,HTTPRoutePathRedirect,HTTPRouteHostRewrite,HTTPRoutePathRewrite,HTTPRouteParentRefPort,HTTPRouteBackendProtocolWebSocket,HTTPRouteBackendProtocolH2C,HTTPRouteRequestMirror,HTTPRouteRequestMultipleMirrors,HTTPRouteRequestPercentageMirror,HTTPRouteRequestTimeout,HTTPRouteBackendTimeout,HTTPRouteBackendRequestHeaderModification,GatewayRouteHostnameIntersectionPrecedence,GatewayHTTPSListenerDetectMisdirectedRequests,BackendTLSPolicy,BackendTLSPolicySANValidation,GatewayBackendClientCertificate,GatewayFrontendClientCertificateValidation,GatewayFrontendClientCertificateValidationInsecureFallback,ListenerSet,HTTPRouteBackendURLRewrite,HTTPRouteNamedRouteRule,GRPCRouteNamedRouteRule,GRPCRouteRequestHeaderModifier,HTTPRoute303RedirectStatusCode,HTTPRoute307RedirectStatusCode,HTTPRoute308RedirectStatusCode,HTTPRouteRetryCodes,HTTPRouteRetryConnectionError,HTTPRouteCORS,HTTPRouteExternalAuth,HTTPRouteExternalAuthHTTP,HTTPRouteExternalAuthForwardBody \
  --usable-address="$USABLE_ADDRESS" --unusable-address="$UNUSABLE_ADDRESS" \
  --organization=null-variable --project=proxelo --url=https://github.com/null-variable/proxelo \
  --version="$release" \
  --contact=https://github.com/null-variable/proxelo/issues \
  --report-output="$root/docs/conformance/gateway-api-$version.yaml"
