"""Exercise the gateway from an agent client using only the standard library."""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

from agentbound import AgentBoundClient, ApprovalRequired, InvocationError
from agentbound.openai import invoke_response_tool


def demo_token():
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    header = {"alg": "HS256", "typ": "agentbound-delegation+jwt"}
    claims = {
        "iss": os.environ["AGENTBOUND_ISSUER"],
        "aud": "agentbound-gateway",
        "sub": "demo-agent",
        "user": "demo-user",
        "sid": "demo-session",
        "exp": int(time.time()) + 60,
        "scopes": [
            {"tool": tool, "resource": resource}
            for tool, resource in (
                ("fixture_read", "public/welcome"),
                ("flow_read", "fixture/customer"),
                ("flow_read", "fixture/external-note"),
                ("flow_model", "model/local"),
                ("flow_deliver", "sink/internal"),
                ("flow_deliver", "sink/external"),
                ("flow_deliver", "sink/reviewed"),
            )
        ],
    }
    unsigned = b".".join(encode(json.dumps(part).encode()) for part in (header, claims))
    key = bytes.fromhex(os.environ["AGENTBOUND_DELEGATION_KEY"])
    signature = hmac.digest(key, unsigned, hashlib.sha256)
    return (unsigned + b"." + encode(signature)).decode()


def review_approval(url, client, artifact, reviewer):
    args = {"resource": "sink/reviewed", "inputs": [artifact]}
    try:
        client.invoke("flow_deliver", args)
    except ApprovalRequired as pending:
        approval_id = pending.approval_id
    else:
        raise RuntimeError("Expected a human approval request")
    endpoint = f"{url.rstrip('/')}/v1/approvals/{approval_id}"
    headers = {"Authorization": f"Bearer {reviewer}"}
    request = urllib.request.Request(endpoint, headers=headers)
    with urllib.request.urlopen(request, timeout=5) as response:
        record = json.load(response)
    if record["request"]["proposal"]["arguments"] != args:
        raise RuntimeError("Review details do not match the original request")
    headers["If-Match"] = '"' + record["digest"] + '"'
    request = urllib.request.Request(endpoint, method="POST", headers=headers)
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 204:
            raise RuntimeError("Reviewer approval failed")
    return args, approval_id


def verify_approved_delivery(client, args, approval_id):
    receipt = client.invoke("flow_deliver", args, approval_id=approval_id)
    if receipt["delivered_to"] != "sink/reviewed":
        raise RuntimeError("Expected a reviewed delivery receipt")
    try:
        client.invoke("flow_deliver", args, approval_id=approval_id)
    except InvocationError as error:
        if (error.status, error.reason) != (403, "approval_invalid"):
            raise
    else:
        raise RuntimeError("Expected replay to be denied")
    print("Approval and broker smoke check passed")


def restart_check(url, client, command, path):
    state = Path(path)
    if command == "prepare":
        customer = client.invoke("flow_read", {"resource": "fixture/customer"})
        args, approval_id = review_approval(url, client, customer["artifact"], os.environ["AGENTBOUND_REVIEWER_TOKEN"])
        state.write_text(json.dumps({"args": args, "approval_id": approval_id}))
    elif command == "resume":
        pending = json.loads(state.read_text())
        verify_approved_delivery(client, pending["args"], pending["approval_id"])
        print("Redis artifact and approval survived gateway restart")
    else:
        raise RuntimeError("invalid restart check command")


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    client = AgentBoundClient(url, demo_token(), "demo-session")
    if len(sys.argv) == 4:
        restart_check(url, client, sys.argv[2], sys.argv[3])
        raise SystemExit(0)
    try:
        client.invoke("fixture_read", {"resource": "private/welcome"})
    except InvocationError as error:
        if (error.status, error.reason) != (403, "outside_delegated_scope"):
            raise
    else:
        raise RuntimeError("Expected private resource to be denied")
    output = invoke_response_tool(client, {
        "type": "function_call", "call_id": "call_fixture", "name": "fixture_read",
        "arguments": '{"resource":"public/welcome"}',
    })
    if output["type"] != "function_call_output" or output["call_id"] != "call_fixture":
        raise RuntimeError("Unexpected Responses tool output")
    result = json.loads(output["output"])
    if result["structuredContent"]["invocations"] != 1:
        raise RuntimeError("Expected one fixture call")
    customer = client.invoke("flow_read", {"resource": "fixture/customer"})
    note = client.invoke("flow_read", {"resource": "fixture/external-note"})
    summary = client.invoke("flow_model", {
        "resource": "model/local",
        "inputs": [customer["artifact"], note["artifact"]],
    })
    if (summary["confidentiality"], summary["integrity"]) != ("confidential", "untrusted"):
        raise RuntimeError("The summary did not inherit its input labels")
    try:
        client.invoke("flow_deliver", {
            "resource": "sink/external", "inputs": [summary["artifact"]],
        })
    except InvocationError as error:
        if (error.status, error.reason) != (403, "flow_confidentiality"):
            raise
    else:
        raise RuntimeError("Expected the external sink to be denied")
    receipt = client.invoke("flow_deliver", {
        "resource": "sink/internal", "inputs": [summary["artifact"]],
    })
    if receipt["delivered_to"] != "sink/internal":
        raise RuntimeError("Expected an internal delivery receipt")
    print("Phase 4 information flow smoke check passed")
    reviewer = os.environ.get("AGENTBOUND_REVIEWER_TOKEN")
    if reviewer:
        if not client.last_request_id:
            raise RuntimeError("Missing gateway audit correlation ID")
        args, approval_id = review_approval(url, client, customer["artifact"], reviewer)
        verify_approved_delivery(client, args, approval_id)
