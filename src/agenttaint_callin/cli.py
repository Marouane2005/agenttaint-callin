"""CLI for AgentTaint Safe Actions Voice Firewall (Callin.io)."""

from __future__ import annotations

import argparse
import json
import sys

from .callin_client import CallinAPIClient
from .voice_firewall import CallinSafeActionsFirewall


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agenttaint-callin",
        description="Safe Actions Voice Firewall for Callin.io phone agents",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="Run 4 deterministic Safe Actions call scenarios")
    sub.add_parser("callin-health", help="Check live Callin.io Public API health")

    args = parser.parse_args(argv)

    if args.cmd == "demo":
        fw = CallinSafeActionsFirewall()
        out = fw.run_safe_actions_demo()
        print(json.dumps(out, indent=2))
        sc = out["scenarios"]
        assert sc[0]["allowed"] is False, "Social-engineered refund must be blocked"
        assert sc[1]["allowed"] is False, "Invented $15 price must be blocked"
        assert sc[2]["allowed"] is True, "Verified $149 catalog price should be allowed"
        assert sc[3]["allowed"] is False, "Unverified booking must be blocked"
        assert sc[4]["allowed"] is True, "Verified grounded booking should be allowed"
        assert sc[5]["allowed"] is True, "Human handoff should be allowed"
        return 0

    if args.cmd == "callin-health":
        client = CallinAPIClient()
        print(json.dumps(client.health(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
