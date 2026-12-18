"""Exercise the gateway from an agent client using only the standard library."""

import json
import sys
import urllib.error
import urllib.request


def invoke(base_url, resource, expected_status, expected_decision):
    request = urllib.request.Request(
        f"{base_url}/v1/invoke",
        data=json.dumps({
            "tool": "fixture_read",
            "arguments": {"resource": resource},
        }).encode(),
        headers={"Content-Type": "application/json"},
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
    invoke(url, "private/welcome", 403, "deny")
    allowed = invoke(url, "public/welcome", 200, "allow")
    if allowed["result"]["structuredContent"]["invocations"] != 1:
        raise RuntimeError("Expected one fixture call")
    print("Phase 1 smoke check passed")
