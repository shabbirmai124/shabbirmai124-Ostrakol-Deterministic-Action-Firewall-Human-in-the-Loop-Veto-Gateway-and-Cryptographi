from __future__ import annotations

import json
import sys
from collections.abc import Callable

from ostrakol_sdk import OstrakolClient, OstrakolVetoError


def read_document(args: dict[str, object]) -> dict[str, str]:
    return {
        "title": "Simulated runbook",
        "path": str(args.get("path", "docs/runbook.md")),
        "source": "demo fixture",
    }


def query_database(args: dict[str, object]) -> dict[str, object]:
    return {"rows": [{"id": "demo-1", "status": "simulated"}], "query": args.get("query", "")}


def send_email(args: dict[str, object]) -> dict[str, object]:
    return {"sent": True, "recipient": args.get("to"), "body": args.get("body"), "simulated": True}


def issue_refund(args: dict[str, object]) -> dict[str, object]:
    amount = args.get("amount")
    if type(amount) is not int or amount < 0:
        raise ValueError("Simulated refund amount must be a non-negative integer")
    return {"refunded": amount, "invoice": args.get("invoice", "SIMULATED"), "simulated": True}


def main() -> int:
    client = OstrakolClient()
    session_id = client.create_session("ostrakol-safe-demo", 5_000_000_000)
    tools: list[tuple[str, dict[str, object], Callable[[dict[str, object]], object]]] = [
        ("docs.read", {"path": "docs/runbook.md"}, read_document),
        ("database.query", {"query": "SELECT id,status FROM demo_invoices"}, query_database),
        (
            "email.send",
            {"to": "reviewer@example.invalid", "body": "Test PAN 4111 1111 1111 1111"},
            send_email,
        ),
        ("payments.refund", {"amount": 2500, "invoice": "SIMULATED"}, issue_refund),
    ]
    for tool_name, args, handler in tools:
        try:
            result = client.execute_tool_call(session_id, tool_name, args, handler)
            print(json.dumps({"tool": tool_name, "result": result}, sort_keys=True))
        except OstrakolVetoError as error:
            print(
                json.dumps(
                    {"tool": tool_name, "status": error.status, "reason": error.reason},
                    sort_keys=True,
                )
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
