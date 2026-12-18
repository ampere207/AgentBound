#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: bash scripts/build-release.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi
mkdir -p "$1"
output=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
if [ -n "$(ls -A "$output")" ]; then
  echo "Release output directory must be empty" >&2
  exit 2
fi

version=$(go run ./cmd/agentbound --version)
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
    -o "$output/agentbound-linux-$arch" ./cmd/agentbound
done

python3 -m pip wheel --no-build-isolation --no-deps --wheel-dir "$output" ./sdk/python
wheel="agentbound_sdk-${version}-py3-none-any.whl"
test -f "$output/$wheel" || {
  echo "Gateway and Python SDK versions do not match" >&2
  exit 1
}
(
  cd "$output"
  sha256sum agentbound-linux-amd64 agentbound-linux-arm64 "$wheel" > SHA256SUMS
)
