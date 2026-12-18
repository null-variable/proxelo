#!/bin/sh
# Runs the Gateway API conformance suite against a cluster where the chart
# is installed with kubernetes.gatewayClass.create=true,
# kubernetes.gatewayProxies.enabled=true (proxies per Gateway, whose
# Services forward the listener ports) and the Gateway API experimental
# CRDs, writing the report to docs/conformance. With serviceType ClusterIP
# the suite must reach cluster IPs, as on OrbStack or kind with a route.
#
#   test/gateway-api/run.sh [gateway-api version]
set -eu
version=${1:-v1.3.0}
root=$(cd "$(dirname "$0")/../.." && pwd)
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
git clone -q --depth 1 -b "$version" https://github.com/kubernetes-sigs/gateway-api "$src"
cd "$src/conformance"
go test . -run TestConformance -timeout 90m -count=1 -args \
  --gateway-class=proxelo \
  --conformance-profiles=GATEWAY-HTTP,GATEWAY-GRPC,GATEWAY-TLS \
  --supported-features=Gateway,GatewayInfrastructurePropagation,HTTPRoute,ReferenceGrant,GRPCRoute,TLSRoute,UDPRoute,GatewayPort8080,HTTPRouteDestinationPortMatching,GatewayHTTPListenerIsolation,HTTPRouteQueryParamMatching,HTTPRouteMethodMatching,HTTPRouteResponseHeaderModification,HTTPRoutePortRedirect,HTTPRouteSchemeRedirect,HTTPRoutePathRedirect,HTTPRouteHostRewrite,HTTPRoutePathRewrite,HTTPRouteParentRefPort,HTTPRouteBackendProtocolWebSocket,HTTPRouteBackendProtocolH2C,HTTPRouteRequestMirror,HTTPRouteRequestMultipleMirrors,HTTPRouteRequestPercentageMirror,HTTPRouteRequestTimeout,HTTPRouteBackendTimeout,HTTPRouteBackendRequestHeaderModification \
  --organization=null-variable --project=proxelo --url=https://github.com/null-variable/proxelo \
  --version="$(git -C "$root" describe --tags --always)" \
  --contact=https://github.com/null-variable/proxelo/issues \
  --report-output="$root/docs/conformance/gateway-api-$version.yaml"
