"""Synthetic loopback smoke for provider, registered stdio MCP and protected flow."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import Request, urlopen

from agentbound import AgentBoundClient, InvocationError


class Provider(BaseHTTPRequestHandler):
    calls = 0

    def log_message(self, *args):
        pass

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.headers["Authorization"] == "Bearer synthetic-provider"
        assert "Synthetic fixture result" in payload["messages"][2]["content"]
        if len(payload["messages"]) == 3:
            args = {"resource": "docs__fixture_read"}
            if payload["messages"][1]["content"] == "invalid":
                args["params"] = {"resource": "private"}
            call = {"id": "read1", "type": "function", "function": {
                "name": "flow_read", "arguments": json.dumps(args)}}
            response = {"finish_reason": "tool_calls", "message": {
                "role": "assistant", "tool_calls": [call]}}
        else:
            assert payload["messages"][-1]["role"] == "tool"
            assert "Synthetic fixture result" in payload["messages"][-1]["content"]
            response = {"finish_reason": "stop", "message": {
                "role": "assistant", "content": "synthetic answer"}}
        Provider.calls += 1
        body = json.dumps({"choices": [response]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


def claims_for_test():

    claims = dict(iss="test", aud="agentbound-gateway", sub="review-agent",
                  user="analyst", attested=True, tenant="lab", task="triage", jti="demo", sid=secrets.token_hex(12),
                  nbf=int(time.time())-1, exp=int(time.time()) + 60, scopes=[
                      {"tool": tool, "resource": resource}
                      for tool, resource in [
                          ("mcp_call", "docs__fixture_read"),
                          ("mcp_call", "review__fixture_read"),
                          ("flow_model", "model/agent"),
                          ("flow_deliver", "sink/internal"),

                      ]])
    return claims


def check(binary, folder, port):
    registry = Path(folder) / "registry.json"
    registry.write_text(json.dumps({"state": folder, "servers": {"docs": {
        "name": "agentbound-fixture", "read_only": True, "executable_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(), "command": [binary, "fixture"],
        "agent_reads": {"fixture_read": {"resource": "public/welcome"}},
        "pins": {"fixture_read": "f692fdb7a886522780203e825e0ff6c61a23be96511bcc59b48bef556ec6b08d"}
    }}}))
    catalog = json.loads(registry.read_text())
    protected = dict(catalog["servers"]["docs"], pins=catalog["servers"]["docs"]["pins"].copy())
    del protected["read_only"], protected["agent_reads"]
    protected["writes"] = ["fixture_read"]
    catalog["servers"]["review"] = protected
    registry.write_text(json.dumps(catalog))
    reviewer = secrets.token_hex(32)
    reviews = Path(folder) / "reviewers"
    reviews.write_text(json.dumps([dict(name="operator", tenant="lab", risk="high",
        resources=["review__fixture_read"], token_sha256=hashlib.sha256(reviewer.encode()).hexdigest())]))
    key = secrets.token_bytes(32)
    env = dict(AGENTBOUND_ISSUER="test", AGENTBOUND_DELEGATION_KEY=key.hex(),
               AGENTBOUND_MCP_REGISTRY=str(registry),
               AGENTBOUND_TOOL_ADMIN_NAME="administrator", AGENTBOUND_TOOL_ADMIN_TOKEN=secrets.token_hex(32),
               AGENTBOUND_MODEL_URL=f"http://127.0.0.1:{port}/chat",
               AGENTBOUND_MODEL_TOKEN="synthetic-provider", AGENTBOUND_MODEL_NAME="synthetic",
               AGENTBOUND_MODEL_CLEARANCE="confidential",
               AGENTBOUND_AUDIT_DATABASE_URL=os.environ["AGENTBOUND_TEST_APPROVAL_DATABASE_URL"],
               AGENTBOUND_APPROVAL_DATABASE_URL=os.environ["AGENTBOUND_TEST_APPROVAL_DATABASE_URL"],
               AGENTBOUND_REVIEWERS=str(reviews),
               AGENTBOUND_OBSERVER_TOKEN=secrets.token_hex(32),
               AGENTBOUND_POLICY_ADMIN_TOKEN=secrets.token_hex(32))
    if os.getenv("AGENTBOUND_TEST_ARTIFACT_REDIS_URL"):
        env["AGENTBOUND_ARTIFACT_REDIS_URL"] = os.environ["AGENTBOUND_TEST_ARTIFACT_REDIS_URL"]
        if os.getenv("SSL_CERT_FILE"):
            env["SSL_CERT_FILE"] = os.environ["SSL_CERT_FILE"]
    if os.getenv("AGENTBOUND_TEST_BROWSER"):
        env["AGENTBOUND_DASHBOARD_DIR"] = str(Path("dashboard/out").resolve())
    grant = claims_for_test()
    access = json.loads(Path("examples/access.json").read_text())
    access["roles"]["research"].append(dict(effect="allow", task="triage", tool="mcp_call",
        resource="review__fixture_read", arguments={"resource": ["public/welcome"]}))
    access["grants"] = {}
    policy = Path(folder)/"policy.json"
    policy.write_text(json.dumps(access))
    ring = Path(folder)/"ring"
    ring.write_text(json.dumps({"active":"test","keys":{"test":secrets.token_hex(32)}}))
    ring.chmod(0o600)
    env.update(AGENTBOUND_KEY_RING=str(ring),AGENTBOUND_ACCESS_POLICY=str(policy))

    @contextmanager
    def replica():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}"
        gateway = subprocess.Popen([binary], env=dict(env, AGENTBOUND_LISTEN=address))
        url = "http://" + address
        try:
            for _ in range(80):
                if gateway.poll() is not None:
                    raise RuntimeError("gateway failed to start")
                try:
                    with urlopen(url + "/readyz", timeout=1) as ready:
                        if ready.status == 204:
                            break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("gateway unavailable")
            yield url
        finally:
            gateway.terminate()
            gateway.wait(timeout=5)

    with replica() as url:
        admin = AgentBoundClient(url, env["AGENTBOUND_POLICY_ADMIN_TOKEN"], "admin")
        observer = AgentBoundClient(url, env["AGENTBOUND_OBSERVER_TOKEN"], "observer")
        operator = AgentBoundClient(url, reviewer, "operator")
        access["grants"] = {"parent": dict(grant, jti="parent"), "demo": dict(grant, parent="parent")}
        admin.register(access, admin.snapshot()["revision"])
        graph = json.loads(subprocess.check_output([binary, "graph", "--local", "--registered"], env=env))
        assert graph["capabilities"] >= 4 and not graph["truncated"]
        token = subprocess.check_output([binary,"issue","demo"],env=env,text=True).strip()
        client = AgentBoundClient(url, token, grant["sid"])
        assert client.discover()[0]["name"] == "docs__fixture_read"
        def rpc(method, params, endpoint=url):
            query = Request(endpoint+"/mcp", json.dumps(dict(
                jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                headers={"Content-Type": "application/json", "Authorization": "Bearer "+token,
                         "X-AgentBound-Session": grant["sid"]})
            with urlopen(query, timeout=5) as reply:
                return json.load(reply)["result"]

        assert rpc("tools/list", {})["tools"][0]["name"] == "docs__fixture_read"
        args = {"resource": "public/welcome"}
        pending = rpc("tools/call", dict(name="review__fixture_read", arguments=args))
        op = pending["structuredContent"]["approval_id"]
        record = operator.review(op)
        assert record["request"]["risk"] == "high"
        operator.review(op, record["digest"])
        dispatched = []
        def retry(endpoint):
            try:
                sender = AgentBoundClient(endpoint, token, grant["sid"])
                reply = sender.mcp_call("review__fixture_read", args, approval_id=op)
                dispatched.append(sender.last_request_id)
                return reply["operation_id"] == op
            except InvocationError as exc:
                assert exc.status == 403
                return False

        with replica() as second, ThreadPoolExecutor(2) as workers:
            assert sum(workers.map(retry, [url, second])) == 1
        details = observer.trace(dispatched[0])
        assert details["delivery"] == "confirmed" and details["review_history"][-1]["state"] == "consumed"
        assert not retry(url)
        for role in (admin, operator, AgentBoundClient(url,env["AGENTBOUND_TOOL_ADMIN_TOKEN"],"tools")):
            try:
                role.trace(dispatched[0])
            except InvocationError as exc:
                assert exc.status in (401,403)
            else:
                raise AssertionError("observer credential required")
        if os.getenv("AGENTBOUND_TEST_BROWSER"):
            subprocess.run(["node","dashboard/e2e/ledger.mjs",url,dispatched[0]],
                           env=dict(os.environ,TEST_OBSERVER=env["AGENTBOUND_OBSERVER_TOKEN"]),check=True)
        tool = rpc("tools/call", dict(name="docs__fixture_read", arguments={"resource": "public/welcome"}))
        assert "Synthetic fixture result" not in json.dumps(tool)
        result = client.run_agent("summarize", [tool["structuredContent"]["artifact"]])
        assert Provider.calls == 2 and len(result["parents"]) == 2 and result["integrity"] == "untrusted"
        assert "mcp/docs__fixture_read" in result["provenance"]
        assert result["confidentiality"] == "confidential"
        args = {"resource": "sink/internal", "inputs": [result["artifact"]]}
        assert client.invoke("flow_deliver", args)["delivered_to"] == "sink/internal"
        args["resource"] = "sink/external"
        try:
            client.invoke("flow_deliver", args)
        except InvocationError as exc:
            assert exc.status == 403 and exc.reason == "outside_delegated_scope"
        else:
            raise AssertionError("ungranted destination reached")
        try:
            client.run_agent("invalid", [tool["structuredContent"]["artifact"]])
        except InvocationError as exc:
            assert exc.status == 400 and Provider.calls == 3
        else:
            raise AssertionError("agent changed operator-owned arguments")
        # A second gateway observes a mismatch against its reviewed catalog.
        pins = catalog["servers"]["review"]["pins"]
        expected = pins["fixture_read"]
        pins["fixture_read"] = "0" * 64
        registry.write_text(json.dumps(catalog))
        def listed(endpoint):
            return [t["name"] for t in rpc("tools/list", {}, endpoint)["tools"]]

        with replica() as second:
            assert "review__fixture_read" not in listed(second)
            assert "review__fixture_read" not in listed(url)
        pins["fixture_read"] = expected
        registry.write_text(json.dumps(catalog))
        with replica() as restarted:
            assert "review__fixture_read" not in listed(restarted)
            approve = Request(restarted + "/v1/ops/reapprove", data=b"review__fixture_read",
                headers={"Authorization": "Bearer " + env["AGENTBOUND_TOOL_ADMIN_TOKEN"], "If-Match": expected})
            with urlopen(approve, timeout=5) as reply:
                assert reply.status == 200
            assert "review__fixture_read" in listed(url)
        print("Managed MCP, inference, two-gateway review and persistent quarantine passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Provider) as provider:
        threading.Thread(target=provider.serve_forever, daemon=True).start()
        try:
            check(str(Path(sys.argv[1]).resolve()), folder, provider.server_port)
        finally:
            provider.shutdown()
