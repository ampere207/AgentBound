"""Client for submitting tool proposals to an AgentBound gateway."""

import json
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

__all__ = ["AgentBoundClient", "InvocationError"]


class InvocationError(Exception):
    """The gateway rejected the invocation or returned an invalid response."""

    def __init__(self, status: int, reason: str):
        self.status = status
        self.reason = reason
        super().__init__(f"AgentBound HTTP {status}: {reason}")


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AgentBoundClient:
    def __init__(
        self, base_url: str, token: str, session: str, *, timeout: float = 5
    ):
        url = urlsplit(base_url)
        local_http = url.scheme == "http" and url.hostname in {
            "localhost", "127.0.0.1", "::1"
        }
        if (
            (url.scheme != "https" and not local_http)
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
        ):
            raise ValueError("expected an HTTPS or loopback HTTP gateway URL")
        if not token or not session or timeout <= 0:
            raise ValueError("token, session and positive timeout are required")
        self._url = base_url.rstrip("/") + "/v1/invoke"
        self._token = token
        self._session = session
        self._timeout = timeout
        self._opener = build_opener(ProxyHandler({}), _NoRedirects())

    def invoke(self, tool: str, arguments: dict) -> dict:
        """Return the MCP result or raise InvocationError for a gateway failure."""
        request = Request(
            self._url,
            data=json.dumps(
                {"tool": tool, "arguments": arguments}, allow_nan=False
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
                "X-AgentBound-Session": self._session,
            },
        )
        try:
            response = self._opener.open(request, timeout=self._timeout)
        except HTTPError as error:
            response = error
        with response:
            payload = response.read(131073)
            if len(payload) > 131072:
                raise InvocationError(response.status, "response_too_large")
            try:
                result = json.loads(payload)
            except ValueError as error:
                raise InvocationError(response.status, "invalid_response") from error
            if not isinstance(result, dict):
                raise InvocationError(response.status, "invalid_response")
            if response.status != 200 or result.get("decision") != "allow":
                reason = result.get("reason")
                raise InvocationError(
                    response.status, reason if isinstance(reason, str) else "invalid_response"
                )
            if not isinstance(result.get("result"), dict):
                raise InvocationError(response.status, "invalid_response")
            return result["result"]
