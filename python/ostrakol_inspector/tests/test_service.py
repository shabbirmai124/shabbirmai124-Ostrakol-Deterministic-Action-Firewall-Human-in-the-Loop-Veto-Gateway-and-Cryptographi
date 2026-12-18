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
