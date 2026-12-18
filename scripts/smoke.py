"""Exercise the gateway from an agent client using only the standard library."""

import base64
import hashlib
import hmac
import json
import os
import sys
import time

from agentbound import AgentBoundClient, InvocationError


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
            )
        ],
    }
    unsigned = b".".join(encode(json.dumps(part).encode()) for part in (header, claims))
    key = bytes.fromhex(os.environ["AGENTBOUND_DELEGATION_KEY"])
    signature = hmac.digest(key, unsigned, hashlib.sha256)
    return (unsigned + b"." + encode(signature)).decode()


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    client = AgentBoundClient(url, demo_token(), "demo-session")
    try:
        client.invoke("fixture_read", {"resource": "private/welcome"})
    except InvocationError as error:
        if (error.status, error.reason) != (403, "outside_delegated_scope"):
            raise
    else:
        raise RuntimeError("Expected private resource to be denied")
    result = client.invoke("fixture_read", {"resource": "public/welcome"})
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
