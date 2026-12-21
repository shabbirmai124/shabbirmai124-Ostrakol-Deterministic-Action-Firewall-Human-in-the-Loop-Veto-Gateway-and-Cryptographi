from __future__ import annotations

from collections.abc import Mapping

FORBIDDEN_METADATA_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api_key",
    "apikey",
    "private_key",
    "secret",
    "password",
    "bearer",
}
FORBIDDEN_OBJECT_KEYS = {"__proto__", "constructor", "prototype"}


def _contains_forbidden_key(value: object, depth: int = 0) -> bool:
    if depth > 24:
        return True
    if isinstance(value, Mapping):
        for key, child in value.items():
            if str(key) in FORBIDDEN_OBJECT_KEYS or _contains_forbidden_key(child, depth + 1):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_key(item, depth + 1) for item in value)
    return False


def inspect_mcp(
    metadata: Mapping[str, object],
    body: Mapping[str, object],
) -> dict[str, object]:
    if not isinstance(metadata, Mapping) or not isinstance(body, Mapping):
        return {"allowed": False, "reason": "mcp_metadata_or_body_not_object"}

    lowered_metadata = {str(key).lower(): value for key, value in metadata.items()}
    if FORBIDDEN_METADATA_KEYS.intersection(lowered_metadata):
        return {"allowed": False, "reason": "credential_in_mcp_metadata"}

    tool_header = metadata.get("tool") or metadata.get("name")
    tool_body = body.get("tool") or body.get("name")
    if tool_header is not None and tool_body is not None:
        if not isinstance(tool_header, str) or not isinstance(tool_body, str):
            return {"allowed": False, "reason": "invalid_mcp_tool_name"}
        if tool_header != tool_body:
            return {"allowed": False, "reason": "mcp_header_body_desync"}

    trace_header = metadata.get("trace_id")
    trace_body = body.get("trace_id")
    if trace_header is not None and trace_body is not None:
        if not isinstance(trace_header, str) or not isinstance(trace_body, str):
            return {"allowed": False, "reason": "invalid_mcp_trace_id"}
        if trace_header != trace_body:
            return {"allowed": False, "reason": "mcp_trace_desync"}

    if _contains_forbidden_key(body):
        return {"allowed": False, "reason": "prototype_sensitive_mcp_key"}

    return {"allowed": True, "reason": "mcp_metadata_body_consistent"}
