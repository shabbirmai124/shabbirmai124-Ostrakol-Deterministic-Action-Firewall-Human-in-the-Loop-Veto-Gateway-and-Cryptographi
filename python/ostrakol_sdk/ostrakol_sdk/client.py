"""Minimal stdlib-only, fail-closed Ostrakol clients."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.client
import json
import math
import os
import time
import uuid
from collections.abc import Callable, Mapping
from decimal import Decimal
from typing import TypeGuard, TypeVar
from urllib.parse import urlsplit

T = TypeVar("T")


class OstrakolVetoError(RuntimeError):
    def __init__(
        self,
        action_id: str | None,
        status: str,
        matched_rule_id: str | None,
        reason: str,
        reviewer_note: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.action_id = action_id
        self.status = status
        self.matched_rule_id = matched_rule_id
        self.reason = reason
        self.reviewer_note = reviewer_note


def _canonical(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("JSON strings must not contain unpaired surrogates") from error
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise ValueError("JSON integers must be within JavaScript's exact integer range")
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON numbers must be finite")
        if value == 0:
            return "0"
        rendered = repr(value).lower()
        if 1e-6 <= abs(value) < 1e21:
            rendered = format(Decimal(rendered), "f")
            if "." in rendered:
                rendered = rendered.rstrip("0").rstrip(".")
            return rendered
        mantissa, separator, exponent = rendered.partition("e")
        if not separator:
            mantissa, exponent = rendered, "0"
        mantissa = mantissa.removesuffix(".0")
        exponent_value = int(exponent)
        exponent_text = f"+{exponent_value}" if exponent_value >= 0 else str(exponent_value)
        return f"{mantissa}e{exponent_text}"
    if isinstance(value, (list, tuple)):
        return f"[{','.join(_canonical(item) for item in value)}]"
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        ordered = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return (
            "{" + ",".join(f"{_canonical(key)}:{_canonical(value[key])}" for key in ordered) + "}"
        )
    raise ValueError(f"Unsupported JSON value: {type(value).__name__}")


def _is_json_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict) and all(isinstance(key, str) for key in value)


class OstrakolClient:
    def __init__(
        self,
        base_url: str | None = None,
        agent_key: str | None = None,
        timeout: float = 130.0,
    ) -> None:
        self.base_url = (
            base_url or os.environ.get("OSTRAKOL_URL", "http://127.0.0.1:4320")
        ).rstrip("/")
        self.agent_key = agent_key or os.environ.get("OSTRAKOL_AGENT_KEY", "")
        if not self.agent_key:
            raise ValueError("OSTRAKOL_AGENT_KEY is required")
        parsed = urlsplit(self.base_url)
        if (
            not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.scheme not in ("http", "https")
        ):
            raise ValueError(
                "Gateway URL must use HTTP(S), include a host, and contain no credentials or query"
            )
        if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("HTTPS is required outside localhost")
        self.gateway_host = parsed.hostname
        self.gateway_port = parsed.port
        self.gateway_scheme = parsed.scheme
        self.timeout = timeout

    def create_session(self, agent_name: str, max_budget_micros: int) -> str:
        if type(max_budget_micros) is not int or max_budget_micros < 0:
            raise ValueError("max_budget_micros must be a non-negative integer")
        result = self._request(
            "POST", "/v1/sessions", {"agentName": agent_name, "maxBudgetMicros": max_budget_micros}
        )
        session_id = result.get("sessionId")
        if not isinstance(session_id, str):
            raise OstrakolVetoError(
                None, "INVALID_RESPONSE", None, "Gateway returned no session ID"
            )
        return session_id

    def execute_tool_call(
        self,
        session_id: str,
        tool_name: str,
        args: Mapping[str, object],
        handler: Callable[[dict[str, object]], T],
        estimated_cost_micros: int = 0,
    ) -> T:
        if type(estimated_cost_micros) is not int or estimated_cost_micros < 0:
            raise ValueError("estimated_cost_micros must be a non-negative integer")
        body = {
            "sessionId": session_id,
            "toolName": tool_name,
            "args": dict(args),
            "estimatedCostMicros": estimated_cost_micros,
        }
        timestamp = str(int(time.time() * 1000))
        request_id = str(uuid.uuid4())
        signature = hmac.new(
            self.agent_key.encode(), f"{timestamp}.{_canonical(body)}".encode(), hashlib.sha256
        ).hexdigest()
        headers = {
            "Authorization": f"Bearer {self.agent_key}",
            "Idempotency-Key": request_id,
            "X-Trace-Id": str(uuid.uuid4()),
            "X-Ostrakol-Timestamp": timestamp,
            "X-Ostrakol-Signature": signature,
        }
        result = self._request("POST", "/v1/intercept", body, headers=headers)
        status = result.get("status")
        if status not in ("APPROVED", "MODIFIED"):
            action_id = result.get("actionId")
            matched_rule_id = result.get("matched_rule_id")
            reason = result.get("reason")
            reviewer_note = result.get("reviewer_note")
            raise OstrakolVetoError(
                action_id if isinstance(action_id, str) else None,
                status if isinstance(status, str) else "DENIED",
                matched_rule_id if isinstance(matched_rule_id, str) else None,
                reason if isinstance(reason, str) else "Action was not approved",
                reviewer_note if isinstance(reviewer_note, str) else None,
            )
        effective_args = result.get("effective_args")
        action_id = result.get("actionId")
        if not isinstance(effective_args, dict) or not isinstance(action_id, str):
            raise OstrakolVetoError(
                None, "INVALID_RESPONSE", None, "Gateway returned an invalid approval response"
            )
        try:
            output = handler(effective_args)
        except Exception:
            self._report_status(action_id, "FAILED")
            raise
        self._report_status(action_id, "EXECUTED")
        return output

    def _report_status(self, action_id: str, status: str) -> None:
        if not action_id or any(ch not in "0123456789abcdefABCDEF-" for ch in action_id):
            raise OstrakolVetoError(None, "INVALID_RESPONSE", None, "Invalid action ID")
        self._request(
            "POST",
            f"/v1/approvals/{action_id}/status",
            {"status": status},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        data = (
            None
            if body is None
            else json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        )
        connection_type = (
            http.client.HTTPSConnection
            if self.gateway_scheme == "https"
            else http.client.HTTPConnection
        )
        parsed = urlsplit(self.base_url)
        connection = connection_type(self.gateway_host, self.gateway_port, timeout=self.timeout)
        request_path = f"{parsed.path.rstrip('/')}{path}"
        request_headers = {
            "content-type": "application/json",
            "Authorization": f"Bearer {self.agent_key}",
            **(headers or {}),
        }
        try:
            connection.request(method, request_path, body=data, headers=request_headers)
            response = connection.getresponse()
            response_body = response.read(1_000_001)
            if response.status >= 500:
                raise OstrakolVetoError(
                    None, "GATEWAY_UNAVAILABLE", None, "Ostrakol unavailable; tool call blocked"
                )
            payload: object = json.loads(response_body)
        except (http.client.HTTPException, TimeoutError, json.JSONDecodeError, OSError) as error:
            raise OstrakolVetoError(
                None, "GATEWAY_UNAVAILABLE", None, "Ostrakol unavailable; tool call blocked"
            ) from error
        finally:
            connection.close()
        if not _is_json_object(payload):
            raise OstrakolVetoError(
                None, "INVALID_RESPONSE", None, "Gateway returned malformed JSON"
            )
        return payload


class AsyncOstrakolClient:
    """Async interface that keeps blocking stdlib HTTP work off the event loop."""

    def __init__(
        self, base_url: str | None = None, agent_key: str | None = None, timeout: float = 130.0
    ) -> None:
        self._client = OstrakolClient(base_url=base_url, agent_key=agent_key, timeout=timeout)

    async def create_session(self, agent_name: str, max_budget_micros: int) -> str:
        return await asyncio.to_thread(self._client.create_session, agent_name, max_budget_micros)

    async def execute_tool_call(
        self,
        session_id: str,
        tool_name: str,
        args: Mapping[str, object],
        handler: Callable[[dict[str, object]], T],
        estimated_cost_micros: int = 0,
    ) -> T:
        return await asyncio.to_thread(
            self._client.execute_tool_call,
            session_id,
            tool_name,
            args,
            handler,
            estimated_cost_micros,
        )
