from ostrakol_inspector.mcp_guard import inspect_mcp
from ostrakol_inspector.service import inspect_sql, inspect_url


def test_select_allowed() -> None:
    assert inspect_sql("SELECT id FROM invoices") == {"allowed": True, "reason": "read_only_query"}


def test_stacked_comment_obfuscation_rejected() -> None:
    assert inspect_sql("SELECT 1; /*hide*/ DROP TABLE users")["allowed"] is False


def test_dml_rejected() -> None:
    assert inspect_sql("DELETE FROM invoices")["allowed"] is False


def test_system_catalog_rejected() -> None:
    assert inspect_sql("SELECT * FROM pg_catalog.pg_tables")["allowed"] is False


def test_parse_error_fails_closed() -> None:
    assert inspect_sql("SELECT FROM")["allowed"] is False


def test_table_allowlist_enforced() -> None:
    assert inspect_sql("SELECT * FROM invoices", {"customers"})["allowed"] is False


def test_url_rejects_metadata_ip() -> None:
    result = inspect_url("https://169.254.169.254/latest/meta-data", {"169.254.169.254"})
    assert result["allowed"] is False


def test_url_requires_https() -> None:
    assert inspect_url("http://example.com", {"example.com"})["allowed"] is False


def test_url_rejects_embedded_credentials() -> None:
    assert inspect_url("https://user:pass@example.com", {"example.com"})["allowed"] is False


def test_mcp_rejects_header_body_tool_desync() -> None:
    assert inspect_mcp({"tool": "email.send"}, {"tool": "database.query"})["allowed"] is False


def test_mcp_rejects_credentials_in_metadata() -> None:
    result = inspect_mcp(
        {"authorization": "Bearer secret"},
        {"tool": "docs.read"},
    )
    assert result["allowed"] is False


def test_mcp_rejects_trace_desync() -> None:
    assert inspect_mcp({"trace_id": "trace-a"}, {"trace_id": "trace-b"})["allowed"] is False


def test_mcp_consistent_request_allowed() -> None:
    result = inspect_mcp(
        {"tool": "docs.read", "trace_id": "trace-a"},
        {"tool": "docs.read", "trace_id": "trace-a"},
    )
    assert result["allowed"] is True


def test_mcp_rejects_nested_prototype_key() -> None:
    assert inspect_mcp({"tool": "docs.read"}, {"tool": "docs.read", "args": {"prototype": {}}})["allowed"] is False


def test_sql_rejects_dangerous_postgres_function() -> None:
    assert inspect_sql("SELECT pg_ls_dir('/')")["allowed"] is False


def test_url_rejects_control_characters() -> None:
    assert inspect_url("https://example.com/\r\nX-Injected: 1", {"example.com"})["allowed"] is False
