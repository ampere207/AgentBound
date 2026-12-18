"""Exercise the gateway from an agent client using only the standard library."""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request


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
        "scopes": [{"tool": "fixture_read", "resource": "public/welcome"}],
    }
    unsigned = b".".join(encode(json.dumps(part).encode()) for part in (header, claims))
    key = bytes.fromhex(os.environ["AGENTBOUND_DELEGATION_KEY"])
    signature = hmac.digest(key, unsigned, hashlib.sha256)
    return (unsigned + b"." + encode(signature)).decode()


def invoke(base_url, token, resource, expected_status, expected_decision):
    request = urllib.request.Request(
        f"{base_url}/v1/invoke",
        data=json.dumps({
            "tool": "fixture_read",
            "arguments": {"resource": resource},
        }).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-AgentBound-Session": "demo-session",
        },
    )
    try:
        response = urllib.request.urlopen(request, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        result = json.load(response)
        if (response.status, result.get("decision")) != (expected_status, expected_decision):
            raise RuntimeError(f"Unexpected response: {response.status} {result}")
        return result


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    token = demo_token()
    invoke(url, token, "private/welcome", 403, "deny")
    allowed = invoke(url, token, "public/welcome", 200, "allow")
    if allowed["result"]["structuredContent"]["invocations"] != 1:
        raise RuntimeError("Expected one fixture call")
    print("Phase 2 smoke check passed")
