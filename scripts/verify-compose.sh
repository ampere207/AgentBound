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
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    "${compose[@]}" logs --no-color >&2 || true
  fi
  "${compose[@]}" down --volumes >&2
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
address=$("${compose[@]}" port gateway 8080)
await_gateway "http://$address"
python3 scripts/smoke.py "http://$address"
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
