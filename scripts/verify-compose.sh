#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

check_dir=$(mktemp -d)
project="agentbound-check-$(openssl rand -hex 6)"
compose=(docker compose -p "$project" -f compose.yaml -f compose.approvals.yaml)
if [ "${AGENTBOUND_VERIFY_MCP_HTTP:-0}" = 1 ]; then
  compose+=(-f compose.mcp-http.yaml)
  export AGENTBOUND_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
fi
if [ "${AGENTBOUND_VERIFY_REDIS:-0}" = 1 ]; then
  compose+=(-f compose.redis.yaml)
  export AGENTBOUND_ARTIFACT_REDIS_PASSWORD="$(openssl rand -hex 32)"
fi
if [ "${AGENTBOUND_VERIFY_CONSOLE:-0}" = 1 ]; then
  compose+=(-f compose.operations.yaml)
  export AGENTBOUND_OBSERVER_TOKEN="$(openssl rand -hex 32)"
fi
# Exercise a locally built Linux release artifact without pulling a builder.
if [ -n "${AGENTBOUND_VERIFY_BINARY:-}" ]; then
  cp "$AGENTBOUND_VERIFY_BINARY" "$check_dir/agentbound"
  cp /etc/ssl/certs/ca-certificates.crt "$check_dir/"
  cat > "$check_dir/Dockerfile" <<'DOCKER'
FROM scratch
COPY agentbound /agentbound
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/agentbound"]
DOCKER
  printf 'services:\n' > "$check_dir/local.yaml"
  for service in gateway reviewed-sink mcp-fixture; do
    if [ "$service" = mcp-fixture ] && [ "${AGENTBOUND_VERIFY_MCP_HTTP:-0}" != 1 ]; then continue; fi
    printf '  %s:\n    build:\n      context: "%s"\n' "$service" "$check_dir" >> "$check_dir/local.yaml"
  done
  compose+=(-f "$check_dir/local.yaml")
fi
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    "${compose[@]}" logs --no-color >&2 || true
  fi
  "${compose[@]}" down --volumes >&2
  rm -rf -- "$check_dir"
}
trap cleanup EXIT

export AGENTBOUND_ISSUER=agentbound-compose-check
export AGENTBOUND_DELEGATION_KEY="$(openssl rand -hex 32)"
export AGENTBOUND_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export AGENTBOUND_REVIEWER_TOKEN="$(openssl rand -hex 32)"
export AGENTBOUND_SINK_TOKEN="$(openssl rand -hex 32)"
export AGENTBOUND_AUDIT_DATABASE_URL=""
export AGENTBOUND_TOOL_PIN=""
export AGENTBOUND_HOST_PORT=0
export PYTHONPATH="${AGENTBOUND_SDK_PATH:-sdk/python}"

await_gateway() {
  python3 - "$1" <<'PYTHON'
import sys
import time
import urllib.error
import urllib.request

for _ in range(30):
    try:
        with urllib.request.urlopen(sys.argv[1] + "/readyz", timeout=2) as response:
            if response.status == 204:
                break
    except urllib.error.URLError:
        time.sleep(1)
else:
    raise SystemExit("Gateway did not start")
PYTHON
}

"${compose[@]}" up --build --wait --wait-timeout 90
"${compose[@]}" run --rm --no-deps isolation-check
address=$("${compose[@]}" port gateway 8080)
await_gateway "http://$address"
python3 scripts/smoke.py "http://$address"
if [ "${AGENTBOUND_VERIFY_CONSOLE:-0}" = 1 ]; then
  python3 - "http://$address" <<'PYTHON'
import json, os, sys, urllib.request
with urllib.request.urlopen(sys.argv[1] + "/", timeout=5) as response:
    assert b"AgentBound" in response.read()
request = urllib.request.Request(sys.argv[1] + "/v1/ops/snapshot?period=7d",
    headers={"Authorization": "Bearer " + os.environ["AGENTBOUND_OBSERVER_TOKEN"]})
with urllib.request.urlopen(request, timeout=5) as response:
    s = json.load(response)
    assert s["role"] == "observer" and s["trend"][-1]["denied"] >= 2
    assert any(e.get("reason") == "approved" for e in s["events"])
print("Live console and redacted runtime evidence passed")
PYTHON
fi
"${compose[@]}" exec -T gateway /agentbound audit checkpoint > "$check_dir/checkpoint.json"
if [ "${AGENTBOUND_VERIFY_REDIS:-0}" = 1 ]; then
  python3 scripts/smoke.py "http://$address" prepare "$check_dir/restart.json"
fi
"${compose[@]}" restart gateway
address=$("${compose[@]}" port gateway 8080)
await_gateway "http://$address"
if [ "${AGENTBOUND_VERIFY_REDIS:-0}" = 1 ]; then
  python3 scripts/smoke.py "http://$address" resume "$check_dir/restart.json"
fi
python3 scripts/smoke.py "http://$address"
"${compose[@]}" exec -T gateway /agentbound audit verify /dev/stdin < "$check_dir/checkpoint.json"
printf 'Compose smoke and checkpoint verification passed\n'
