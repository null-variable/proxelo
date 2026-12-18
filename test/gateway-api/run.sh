#!/bin/sh
# Runs the Gateway API conformance suite against a cluster where the chart
# is installed with kubernetes.gatewayClass.create=true,
# kubernetes.gatewayProxies.enabled=true (proxies per Gateway, whose
# Services forward the listener ports) and the Gateway API experimental
# CRDs, writing the report to docs/conformance. With serviceType ClusterIP
# the suite must reach cluster IPs, as on OrbStack or kind with a route.
# GatewayStaticAddresses needs an IP the Gateway's Service can take and one
# it cannot: with ClusterIP Services, a free and an out-of-range address of
# the cluster's Service CIDR (kubectl get servicecidr).
#
#   USABLE_ADDRESS=192.168.194.250 UNUSABLE_ADDRESS=10.250.0.1 \
#     test/gateway-api/run.sh [gateway-api version]
set -eu
version=${1:-v1.3.0}
: "${USABLE_ADDRESS:?a free IP address of the Service CIDR}" "${UNUSABLE_ADDRESS:?an IP address outside it}"
root=$(cd "$(dirname "$0")/../.." && pwd)
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
git clone -q --depth 1 -b "$version" https://github.com/kubernetes-sigs/gateway-api "$src"
cd "$src/conformance"
# The suite takes the address pools only as options.
cat > conformance_test.go <<EOF
package conformance_test

import (
	"testing"

	"sigs.k8s.io/gateway-api/apis/v1beta1"
	"sigs.k8s.io/gateway-api/conformance"
)

func TestConformance(t *testing.T) {
	opts := conformance.DefaultOptions(t)
	ip := v1beta1.AddressType("IPAddress")
	opts.UsableNetworkAddresses = []v1beta1.GatewaySpecAddress{{Type: &ip, Value: "$USABLE_ADDRESS"}}
	opts.UnusableNetworkAddresses = []v1beta1.GatewaySpecAddress{{Type: &ip, Value: "$UNUSABLE_ADDRESS"}}
	conformance.RunConformanceWithOptions(t, opts)
}
EOF
go test . -run TestConformance -timeout 90m -count=1 -args \
  --gateway-class=proxelo \
  --conformance-profiles=GATEWAY-HTTP,GATEWAY-GRPC,GATEWAY-TLS \
  --supported-features=Gateway,GatewayInfrastructurePropagation,GatewayStaticAddresses,GatewayAddressEmpty,HTTPRoute,ReferenceGrant,GRPCRoute,TLSRoute,UDPRoute,GatewayPort8080,HTTPRouteDestinationPortMatching,GatewayHTTPListenerIsolation,HTTPRouteQueryParamMatching,HTTPRouteMethodMatching,HTTPRouteResponseHeaderModification,HTTPRoutePortRedirect,HTTPRouteSchemeRedirect,HTTPRoutePathRedirect,HTTPRouteHostRewrite,HTTPRoutePathRewrite,HTTPRouteParentRefPort,HTTPRouteBackendProtocolWebSocket,HTTPRouteBackendProtocolH2C,HTTPRouteRequestMirror,HTTPRouteRequestMultipleMirrors,HTTPRouteRequestPercentageMirror,HTTPRouteRequestTimeout,HTTPRouteBackendTimeout,HTTPRouteBackendRequestHeaderModification \
  --organization=null-variable --project=proxelo --url=https://github.com/null-variable/proxelo \
  --version="$(git -C "$root" describe --tags --always)" \
  --contact=https://github.com/null-variable/proxelo/issues \
  --report-output="$root/docs/conformance/gateway-api-$version.yaml"
