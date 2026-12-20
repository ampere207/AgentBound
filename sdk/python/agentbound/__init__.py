"""Client for submitting tool proposals to an AgentBound gateway."""

import json
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

__all__ = ["AgentBoundClient", "ApprovalRequired", "InvocationError"]


class InvocationError(Exception):
    """The gateway rejected the invocation or returned an invalid response."""

    def __init__(self, status: int, reason: str):
        self.status = status
        self.reason = reason
        super().__init__(f"AgentBound HTTP {status}: {reason}")


class ApprovalRequired(InvocationError):
    def __init__(self, approval_id: str, reason: str):
        self.approval_id = approval_id
        super().__init__(202, reason)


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
        self.last_request_id: str | None = None
        self._opener = build_opener(ProxyHandler({}), _NoRedirects())

    def invoke(self, tool: str, arguments: dict, *, approval_id: str | None = None) -> dict:
        """Return a receipt and expose its audit ID on this client instance."""
        self.last_request_id = None
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._token}",
            "X-AgentBound-Session": self._session,
        }
        if approval_id is not None:
            headers["X-AgentBound-Approval"] = approval_id
        request = Request(
            self._url,
            data=json.dumps(
                {"tool": tool, "arguments": arguments}, allow_nan=False
            ).encode(),
            headers=headers,
        )
        try:
            response = self._opener.open(request, timeout=self._timeout)
        except HTTPError as error:
            response = error
        with response:
            self.last_request_id = response.headers.get("X-AgentBound-Request-ID")
            payload = response.read(131073)
            if len(payload) > 131072:
                raise InvocationError(response.status, "response_too_large")
            try:
                result = json.loads(payload)
            except ValueError as error:
                raise InvocationError(response.status, "invalid_response") from error
            if not isinstance(result, dict):
                raise InvocationError(response.status, "invalid_response")
            if response.status == 202 and result.get("decision") == "require_approval":
                approval = result.get("approval_id")
                if isinstance(approval, str) and approval:
                    raise ApprovalRequired(approval, "human_approval_required")
            if response.status != 200 or result.get("decision") != "allow":
                reason = result.get("reason")
                raise InvocationError(
                    response.status, reason if isinstance(reason, str) else "invalid_response"
                )
            if not isinstance(result.get("result"), dict):
                raise InvocationError(response.status, "invalid_response")
            return result["result"]

    def run_agent(self, task: str, inputs: list[str] | None = None) -> dict:
        """Run a public instruction with optional protected context handles."""
        return self.invoke("flow_model", {
            "resource": "model/agent", "task": task, "inputs": inputs or [],
        })

    def ingest(self, text: str, *, source: str = "document") -> dict:
        """Store a retrieved document, memory entry or message as a protected input."""
        if source not in ("document", "memory", "message", "attachment", "history", "user", "unknown"):
            raise ValueError("unknown context source")
        return self.invoke("flow_ingest", {"resource": "context/" + source, "task": text})

    def mcp_call(self, resource: str, params: dict, *, approval_id: str | None = None) -> dict:
        """Return the gateway-owned artifact for a registered MCP tool result."""
        return self.invoke("mcp_call", {"resource": resource, "params": params}, approval_id=approval_id)

    def read_enterprise(self, alias: str) -> dict:
        """Read a fixed registered source into a protected artifact."""
        return self.invoke("flow_read", {"resource": "enterprise/" + alias})

    def request_action(self, alias: str, artifact: str, *, approval_id: str | None = None) -> dict:
        """Request review or resubmit the same enterprise operation after approval."""
        return self.invoke("flow_deliver", {
            "resource": "enterprise/" + alias, "inputs": [artifact],
        }, approval_id=approval_id)
