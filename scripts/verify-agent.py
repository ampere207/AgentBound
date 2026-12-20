"""Synthetic loopback smoke for provider, registered stdio MCP and protected flow."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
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
                  user="analyst", tenant="lab", task="triage", jti="demo", sid="s",
                  nbf=int(time.time())-1, exp=int(time.time()) + 60, scopes=[
                      {"tool": tool, "resource": resource}
                      for tool, resource in [
                          ("mcp_call", "docs__fixture_read"),
                          ("flow_model", "model/agent"),
                          ("flow_deliver", "sink/internal"),

                      ]])
    return claims


def check(binary, folder, port):
    registry = Path(folder) / "registry.json"
    registry.write_text(json.dumps({"state": folder, "servers": {"docs": {
        "name": "agentbound-fixture", "command": [binary, "fixture"],
        "agent_reads": {"fixture_read": {"resource": "public/welcome"}},
        "pins": {"fixture_read": "f692fdb7a886522780203e825e0ff6c61a23be96511bcc59b48bef556ec6b08d"}
    }}}))
    key = secrets.token_bytes(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    env = dict(AGENTBOUND_ISSUER="test", AGENTBOUND_DELEGATION_KEY=key.hex(),
               AGENTBOUND_LISTEN=address, AGENTBOUND_MCP_REGISTRY=str(registry),
               AGENTBOUND_MODEL_URL=f"http://127.0.0.1:{port}/chat",
               AGENTBOUND_MODEL_TOKEN="synthetic-provider", AGENTBOUND_MODEL_NAME="synthetic",
               AGENTBOUND_MODEL_CLEARANCE="confidential",
               AGENTBOUND_AUDIT_DATABASE_URL=os.environ["AGENTBOUND_TEST_APPROVAL_DATABASE_URL"],
               AGENTBOUND_ACCESS_POLICY="examples/access.json")
    grant = claims_for_test()
    access = json.loads(Path("examples/access.json").read_text())
    access["grants"] = {"demo": grant}
    policy = Path(folder)/"policy.json"
    policy.write_text(json.dumps(access))
    ring = Path(folder)/"ring"
    ring.write_text(json.dumps({"active":"test","keys":{"test":secrets.token_hex(32)}}))
    ring.chmod(0o600)
    env.update(AGENTBOUND_KEY_RING=str(ring),AGENTBOUND_ACCESS_POLICY=str(policy))
    token = subprocess.check_output([binary,"issue","demo"],env=env,text=True).strip()
    gateway = subprocess.Popen([binary], env=env)
    try:
        url = "http://" + address
        for _ in range(50):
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
        client = AgentBoundClient(url, token, "s")
        def rpc(method, params):
            query = Request(url+"/mcp", json.dumps(dict(
                jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                headers={"Content-Type": "application/json", "Authorization": "Bearer "+token,
                         "X-AgentBound-Session": "s"})
            with urlopen(query, timeout=5) as reply:
                return json.load(reply)["result"]

        assert rpc("tools/list", {})["tools"][0]["name"] == "docs__fixture_read"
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
        print("Protected MCP, model context and managed access smoke passed")
    finally:
        gateway.terminate()
        gateway.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Provider) as provider:
        threading.Thread(target=provider.serve_forever, daemon=True).start()
        try:
            check(str(Path(sys.argv[1]).resolve()), folder, provider.server_port)
        finally:
            provider.shutdown()
