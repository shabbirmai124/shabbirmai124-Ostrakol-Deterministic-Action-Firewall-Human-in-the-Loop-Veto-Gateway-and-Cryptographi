from __future__ import annotations

import ipaddress
import json
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast
from urllib.parse import urlsplit

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from .mcp_guard import inspect_mcp

MAX_BODY = 64 * 1024
BLOCKED_NODE_NAMES = {
    "Drop",
    "Alter",
    "Create",
    "TruncateTable",
    "Delete",
    "Update",
    "Insert",
    "Grant",
    "Revoke",
    "Command",
    "Copy",
    "Set",
    "Execute",
    "Prepare",
}
BLOCKED_FUNCTIONS = {
    "LOAD_FILE",
    "INTO_OUTFILE",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_WRITE_FILE",
    "PG_LS_DIR",
    "PG_STAT_FILE",
    "PG_EXECUTE_SERVER_PROGRAM",
    "LO_IMPORT",
    "LO_EXPORT",
    "LO_GET",
    "QUERY_TO_XML",
    "DBLINK",
    "PG_SLEEP",
}
SYSTEM_SCHEMAS = {"pg_catalog", "information_schema", "mysql", "sys"}


def inspect_sql(query: str, allowed_tables: set[str] | None = None) -> dict[str, object]:
    if not query or len(query.encode("utf-8")) > MAX_BODY:
        return {"allowed": False, "reason": "empty_or_oversized_query"}
    try:
        statements = sqlglot.parse(query, read="postgres")
    except ParseError:
        return {"allowed": False, "reason": "sql_parse_error"}
    if len(statements) != 1 or statements[0] is None:
        return {"allowed": False, "reason": "multiple_or_empty_statements"}
    tree = statements[0]
    if not isinstance(tree, (exp.Select, exp.Union, exp.Subquery)):
        return {"allowed": False, "reason": "read_only_select_required"}
    for node in tree.walk():
        if type(node).__name__ in BLOCKED_NODE_NAMES:
            return {"allowed": False, "reason": "mutating_or_command_ast"}
        if isinstance(node, exp.Func) and node.sql_name().upper() in BLOCKED_FUNCTIONS:
            return {"allowed": False, "reason": "dangerous_function"}
        if isinstance(node, exp.Table):
            database = (node.db or "").lower()
            name = node.name.lower()
            if database in SYSTEM_SCHEMAS or name.startswith("pg_"):
                return {"allowed": False, "reason": "system_catalog_access"}
            if allowed_tables is not None and name not in allowed_tables:
                return {"allowed": False, "reason": "table_not_allowlisted"}
    return {"allowed": True, "reason": "read_only_query"}


def _public_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_global


def inspect_url(value: str, allowed_domains: set[str]) -> dict[str, object]:
    if not value or len(value) > 4096 or any(ord(ch) < 33 or ord(ch) == 127 for ch in value):
        return {"allowed": False, "reason": "empty_or_oversized_url"}
    try:
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return {"allowed": False, "reason": "https_without_credentials_required"}
        hostname = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if not any(
            hostname == domain or hostname.endswith("." + domain) for domain in allowed_domains
        ):
            return {"allowed": False, "reason": "domain_not_allowlisted"}
        addresses = {
            str(item[4][0])
            for item in socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        }
        if not addresses or any(not _public_address(address) for address in addresses):
            return {"allowed": False, "reason": "private_or_non_global_address"}
    except (ValueError, OSError, UnicodeError):
        return {"allowed": False, "reason": "url_resolution_failed"}
    return {"allowed": True, "reason": "allowlisted_public_https"}


def _json_depth(value: object, level: int = 0) -> int:
    if level > 24:
        return level
    if isinstance(value, dict):
        record = cast(dict[str, object], value)
        return max([level, *(_json_depth(item, level + 1) for item in record.values())])
    if isinstance(value, list):
        return max([level, *(_json_depth(item, level + 1) for item in value)])
    return level


class Handler(BaseHTTPRequestHandler):
    server_version = "OstrakolInspector/1"
    token = os.environ.get("INSPECTOR_TOKEN", "")
    table_allowlist = {
        item.strip().lower()
        for item in os.environ.get("SQL_TABLE_ALLOWLIST", "").split(",")
        if item.strip()
    }
    domain_allowlist = {
        item.strip().lower()
        for item in os.environ.get("URL_DOMAIN_ALLOWLIST", "").split(",")
        if item.strip()
    }

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send(200, {"status": "healthy"})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self.token or not _constant_equal(
            self.headers.get("x-inspector-token", ""), self.token
        ):
            self._send(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            if length <= 0 or length > MAX_BODY:
                self._send(413, {"error": "invalid_body_size"})
                return
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict) or _json_depth(data) > 24:
                self._send(400, {"error": "invalid_json_body"})
                return
            path = self.path.split("?", 1)[0]
            if path == "/inspect/sql" and isinstance(data.get("query"), str):
                tables = self.table_allowlist or None
                self._send(200, inspect_sql(data["query"], tables))
                return
            if path == "/inspect/url" and isinstance(data.get("url"), str):
                self._send(200, inspect_url(data["url"], self.domain_allowlist))
                return
            if path == "/inspect/mcp":
                metadata = data.get("metadata")
                body = data.get("body")
                if isinstance(metadata, dict) and isinstance(body, dict):
                    self._send(200, inspect_mcp(metadata, body))
                    return
            self._send(400, {"error": "invalid_inspection_request"})
        except (ValueError, json.JSONDecodeError):
            self._send(400, {"error": "malformed_json"})

    def _send(self, status: int, value: dict[str, object]) -> None:
        encoded = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(encoded)))
        self.send_header("x-content-type-options", "nosniff")
        self.send_header("referrer-policy", "no-referrer")
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)


def _constant_equal(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left.encode(), right.encode())


def main() -> None:
    if not Handler.token:
        raise RuntimeError("INSPECTOR_TOKEN is required")
    host = os.environ.get("INSPECTOR_HOST", "127.0.0.1")
    server = ThreadingHTTPServer((host, int(os.environ.get("PORT", "4330"))), Handler)
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
