#!/usr/bin/env bash
# Build the patched CLI from the upstream version in the public Go checksum log.
set -euo pipefail
export GOTOOLCHAIN=local GOWORK=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOSUMDB='' GONOPROXY='' CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.27.5
module=github.com/aquasecurity/trivy
go mod download "$module@v0.77.0"
cat "$(go env GOMODCACHE)/cache/download/$module/@v/v0.77.0.ziphash"
echo
mkdir /scanner-src /out
cp -R "$(go env GOMODCACHE)/$module@v0.77.0/." /scanner-src/
cd /scanner-src
chmod u+w . go.mod go.sum
# Corrected versions of modules that Trivy v0.77.0 itself still has in an older one.
otlp=go.opentelemetry.io/otel/exporters/otlp
fixed="golang.org/x/net@v0.64.0 $otlp/otlptrace@v1.48.0 $otlp/otlptrace/otlptracegrpc@v1.48.0 $otlp/otlpmetric/otlpmetricgrpc@v1.48.0"
for each in $fixed; do go mod edit -require="$each"; done
# Resolve the graph, then verify every cached module before compilation.
go list -mod=mod -deps ./cmd/trivy >/dev/null
go mod verify
export GOPROXY=off
go build -p 2 -trimpath -buildvcs=false -mod=readonly \
  -ldflags="-s -w -buildid= -X main.version=0.77.0 -X main.ver=0.77.0 -X $module/pkg/version/app.ver=0.77.0" \
  -o /out/trivy ./cmd/trivy
go version -m /out/trivy > /tmp/metadata
# What the finished program really contains: each of them once, in exactly this version and not replaced.
awk -v fixed="$fixed" 'BEGIN{n=split(fixed,list," "); for(i=1;i<=n;i++){split(list[i],part,"@"); want[part[1]]=part[2]}}
     NR==1 && $2=="go1.27.5"{ok=1}
     $1=="path" && $2=="github.com/aquasecurity/trivy/cmd/trivy"{cli=1}
     $1=="=>" && (last in want){bad=1}
     $1=="dep" && ($2 in want){if($3==want[$2] && !seen[$2]++) good++; else bad=1}
     {last=$2} END{exit !(ok && cli && good==n && !bad)}' /tmp/metadata
/out/trivy --version
/out/trivy sbom --help >/dev/null
/out/trivy image --help >/dev/null
go clean -cache -modcache
rm -rf /scanner-src
