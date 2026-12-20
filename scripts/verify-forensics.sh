#!/usr/bin/env bash
# Disposable Linux smoke test. Requires local PostgreSQL tools and Bubblewrap.
set -euo pipefail
umask 077
export PATH=$(pg_config --bindir):$PATH
d=$(mktemp -d)
initdb -D "$d/db" --auth-local=trust --auth-host=reject >/dev/null
pg_ctl -D "$d/db" -l "$d/log" -o "-k $d -c listen_addresses='' -c fsync=off" start >/dev/null
cleanup() {
    pg_ctl -D "$d/db" stop >/dev/null
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$d"
}
trap cleanup EXIT
export AGENTBOUND_TEST_APPROVAL_DATABASE_URL="host=$d dbname=postgres sslmode=disable"
CGO_ENABLED=0 go build -o "$d/gateway" ./cmd/agentbound
PYTHONPATH=sdk/python python3 scripts/verify-agent.py "$d/gateway"
export AGENTBOUND_AUDIT_DATABASE_URL="$AGENTBOUND_TEST_APPROVAL_DATABASE_URL"
"$d/gateway" audit archive "$d/archive" >"$d/checkpoint"
pg_dump -h "$d" -Fc postgres >"$d/backup"
createdb -h "$d" restored
pg_restore --exit-on-error -h "$d" -d restored "$d/backup"
AGENTBOUND_AUDIT_DATABASE_URL="host=$d dbname=restored sslmode=disable" "$d/gateway" audit verify "$d/checkpoint"
id=$(psql -h "$d" postgres -Atc "select request_id from agentbound_audit_events where convert_from(event,'UTF8')::jsonb->>'reason'='approved' and convert_from(event,'UTF8')::jsonb->>'operation'='mcp_call' order by sequence desc limit 1")
env -i /usr/bin/bwrap --unshare-all --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind "$d/gateway" /gateway --ro-bind "$d/archive" /archive --ro-bind "$d/checkpoint" /checkpoint --dev /dev /gateway replay /archive /checkpoint "$id" |grep '"matched"'
