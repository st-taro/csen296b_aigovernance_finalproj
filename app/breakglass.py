"""Host-only break-glass kill-switch CLI.

Usage:
    python -m app.breakglass revoke --reason "..."
    python -m app.breakglass restore --reason "..."
"""
import argparse
import getpass

from app import audit, db


def set_authority(revoked: bool, reason: str) -> dict:
    reason = (reason or "").strip()
    if not reason:      # review F-9: the plan (RT 8.2, G5) requires a reason for a break-glass change
        raise ValueError("a reason is required for a break-glass change (--reason \"...\")")
    actor = f"breakglass:{getpass.getuser()}"
    state = {"revoked": revoked, "by": actor, "at": db.now_iso(), "note": reason[:300]}
    db.set_agent_authority(state)      # review H-1: waits for a consequential call that is already running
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
        child.add_argument("--reason", required=True, help="Evidence or incident reason (required)")
    args = parser.parse_args()
    db.seed()
    try:
        print(set_authority(args.action == "revoke", args.reason))
    except ValueError as e:
        parser.error(str(e))      # exit status 2, nothing changed


if __name__ == "__main__":
    main()
