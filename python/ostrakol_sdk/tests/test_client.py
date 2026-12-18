import pytest
from ostrakol_sdk.client import OstrakolClient, OstrakolVetoError, _canonical


def test_canonical_sorts_nested_keys() -> None:
    assert _canonical({"z": 1, "a": {"y": 2, "b": 3}}) == '{"a":{"b":3,"y":2},"z":1}'


def test_canonical_matches_javascript_number_and_key_serialization() -> None:
    assert _canonical({"amount": 1.0, "small": 1e-7, "large": 1e20}) == (
        '{"amount":1,"large":100000000000000000000,"small":1e-7}'
    )
    assert _canonical({"\U00010000": 1, "\ue000": 2}) == '{"\U00010000":1,"\ue000":2}'


def test_canonical_rejects_values_javascript_would_change() -> None:
    with pytest.raises(ValueError):
        _canonical({"unsafe": 9_007_199_254_740_992})
    with pytest.raises(ValueError):
        _canonical({"nan": float("nan")})


def test_veto_error_keeps_review_context() -> None:
    error = OstrakolVetoError("a1", "REJECTED", "deny-sql", "blocked", "reviewed")
    assert (error.action_id, error.status, error.matched_rule_id, error.reviewer_note) == (
        "a1",
        "REJECTED",
        "deny-sql",
        "reviewed",
    )


def test_empty_key_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OSTRAKOL_AGENT_KEY", raising=False)
    with pytest.raises(ValueError):
        OstrakolClient(agent_key="")


def test_non_http_gateway_url_rejected() -> None:
    with pytest.raises(ValueError):
        OstrakolClient(base_url="ftp://127.0.0.1", agent_key="test")


def test_modified_args_are_used_and_execution_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    client = OstrakolClient(agent_key="test")
    calls: list[tuple[str, object]] = []
    responses = iter(
        [
            {"actionId": "action-1", "status": "MODIFIED", "effective_args": {"amount": 100}},
            {"actionId": "action-1", "status": "EXECUTED"},
        ]
    )
    monkeypatch.setattr(
        client,
        "_request",
        lambda method, path, body=None, headers=None: (calls.append((path, body)), next(responses))[
            1
        ],
    )
    result = client.execute_tool_call(
        "session-1", "refund", {"amount": 1000}, lambda args: int(args["amount"])
    )
    assert result == 100
    assert calls[1] == ("/v1/approvals/action-1/status", {"status": "EXECUTED"})


def test_denial_never_calls_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    client = OstrakolClient(agent_key="test")
    monkeypatch.setattr(
        client,
        "_request",
        lambda *args, **kwargs: {"actionId": "a1", "status": "REJECTED", "reason": "denied"},
    )
    called = False

    def handler(_: dict[str, object]) -> None:
        nonlocal called
        called = True

    with pytest.raises(OstrakolVetoError):
        client.execute_tool_call("session-1", "refund", {}, handler)
    assert not called


def test_rejects_float_budget() -> None:
    client = OstrakolClient(agent_key="test")
    with pytest.raises(ValueError):
        client.create_session("demo", 1.5)
