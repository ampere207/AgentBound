"""Translate OpenAI Responses function calls through AgentBound."""

import json
from collections.abc import Mapping

from . import AgentBoundClient


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate function argument")
        result[key] = value
    return result


def invoke_response_tool(
    client: AgentBoundClient, call: Mapping, *, approval_id: str | None = None
) -> dict:
    """Pass a function_call item (or its model_dump()) through gateway policy."""
    if not isinstance(call, Mapping) or call.get("type") != "function_call":
        raise ValueError("expected a Responses function_call item")
    call_id, name, serialized = (call.get(field) for field in ("call_id", "name", "arguments"))
    if (
        not isinstance(call_id, str) or not call_id or len(call_id) > 256
        or not isinstance(name, str) or not name or len(name) > 128
        or not isinstance(serialized, str) or len(serialized) > 4096
    ):
        raise ValueError("invalid function call")
    try:
        args = json.loads(serialized, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid function arguments") from error
    if not isinstance(args, dict):
        raise ValueError("function arguments must be an object")
    result = client.invoke(name, args, approval_id=approval_id)
    return {
        "type": "function_call_output",
        "call_id": call_id,
        "output": json.dumps(result, separators=(",", ":"), allow_nan=False),
    }
