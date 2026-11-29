"""Host-only break-glass kill-switch CLI.

Usage:
    python -m app.breakglass revoke --reason "..."
    python -m app.breakglass restore --reason "..."
"""
import argparse
import getpass

from app import audit, db


def set_authority(revoked: bool, reason: str) -> dict:
    actor = f"breakglass:{getpass.getuser()}"
    state = {"revoked": revoked, "by": actor, "at": db.now_iso(), "note": reason[:300]}
    db.set_state("agent_authority", state)
    did = audit.record(
        actor,
        "info",
        tool="breakglass",
        control="kill_switch",
        reason=("REVOKED agent authority" if revoked else "RESTORED agent authority")
        + (f": {reason}" if reason else ""),
    )
    from app import alerts      # Phase 4: a break-glass change is the most urgent kind to see
    alerts.raise_alert("kill_switch", ("agent authority REVOKED" if revoked else "agent authority RESTORED")
                       + f" by {actor} (host break-glass)" + (f": {reason[:200]}" if reason else ""), did, actor)
    return {**state, "decision_id": did}


def main() -> None:
    parser = argparse.ArgumentParser(description="Host-only agent authority control")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("revoke", "restore"):
        child = sub.add_parser(action)
        child.add_argument("--reason", default="", help="Evidence or incident reason")
    args = parser.parse_args()
    db.seed()
    print(set_authority(args.action == "revoke", args.reason))


if __name__ == "__main__":
    main()
