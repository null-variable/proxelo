#!/bin/sh
# Runs the Gateway API mesh conformance profiles through a Proxelo waypoint
# (waypoint.yaml), writing the report to docs/conformance. The cluster needs
# Istio in ambient mode, the Gateway API experimental CRDs of the same
# version and the chart installed as for run.sh.
#
#   [RELEASE=v0.1.10] test/gateway-api/mesh.sh [gateway-api version]
set -eu
version=${1:-v1.7.1}
root=$(cd "$(dirname "$0")/../.." && pwd)
# RELEASE names the installed chart's release when the tree is past it.
release=${RELEASE:-$(git -C "$root" describe --tags --always)}
kubectl apply -f "$root/test/gateway-api/waypoint.yaml"
kubectl -n proxelo-waypoint wait --for=condition=Programmed gateway/waypoint --timeout=120s
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
git clone -q --depth 1 -b "$version" https://github.com/kubernetes-sigs/gateway-api "$src"
cd "$src/conformance"
go test . -run TestConformance -timeout 40m -count=1 -args \
  --gateway-class=proxelo \
  --conformance-profiles=MESH-HTTP,MESH-GRPC \
  --supported-features=Mesh,HTTPRoute,GRPCRoute,ReferenceGrant,HTTPRouteResponseHeaderModification,HTTPRouteParentRefPort,MeshClusterIPMatching,MeshConsumerRoute,MeshHTTPRouteRewritePath,MeshHTTPRouteSchemeRedirect,MeshHTTPRouteRedirectPort,MeshHTTPRouteRedirectPath,MeshHTTPRouteBackendRequestHeaderModification,MeshHTTPRouteQueryParamMatching,MeshHTTPRouteNamedRouteRule \
  --namespace-labels=istio.io/dataplane-mode=ambient,istio.io/use-waypoint=waypoint,istio.io/use-waypoint-namespace=proxelo-waypoint \
  --organization=null-variable --project=proxelo --url=https://github.com/null-variable/proxelo \
  --version="$release" \
  --contact=https://github.com/null-variable/proxelo/issues \
  --report-output="$root/docs/conformance/gateway-api-$version-mesh.yaml"
