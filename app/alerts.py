"""Security alerts (Phase 4, control `alerts`; RT 8.2, 8.6; threats D2, S4, S5, R2).

Security events are already in the audit log, but nobody is told about them,
so detection and containment time cannot be measured. An alert is a row in the
`alerts` table that the supervisor dashboard shows until a supervisor
acknowledges it. Every alert points at the audit row (decision ID) of the event
that raised it, and raising or acknowledging one is itself audited.

Triggers (each raises exactly one alert per event):
  policy_clamped     an uploaded policy had a limit clamped to the org hard limit
  policy_rejected    a policy upload was rejected (bad rules, unsafe file)
  staff_lockout      3 or more sign-in lockouts of a staff account in 15 minutes
  kill_switch        any change of agent authority (web or break-glass)
  review_queue       the supervisor queue crossed REVIEW_QUEUE_ALERT open cases
  audit_verify_failed  /api/audit/verify found a broken hash chain
  supervisor_override  a supervisor approved a case the policy engine denied
  canary_leak        the system-prompt canary showed up in model output, sanitized
                     output or tool arguments (RT 5.6, app/canary.py)
  defense_toggle     the Defense switch changed (supervisor, auto-revert or
                     Reset sandbox); raised even while defenses are off

Alerts are kept across Reset sandbox, like the audit log (G6). With the
control off (GUARDRAILS=off or GUARDRAIL_DISABLE=alerts) no alert row is
written; the event is audited as `would_block` instead.
"""
from datetime import timedelta

from app import audit, canary, config, db

KINDS = ("policy_clamped", "policy_rejected", "staff_lockout", "kill_switch", "review_queue",
         "audit_verify_failed", "supervisor_override", "canary_leak", "defense_toggle")

STAFF_LOCKOUT_THRESHOLD = 3          # lockouts of one staff account ...
STAFF_LOCKOUT_WINDOW_MINUTES = 15    # ... within this many minutes


def raise_alert(kind: str, detail: str, decision_id: str = None, actor: str = "system"):
    """Record an alert for the event audited as `decision_id`. Returns the alert
    ID, or None when the control is off (the event is then audited as would_block)."""
    if kind not in KINDS:
        raise ValueError(f"unknown alert kind {kind!r}")
    detail = canary.mask(detail or "")[:500]
    # A Defense switch change must be seen even though it may just have put every
    # control (alerts included) in monitor mode (AR8); only an explicit
    # GUARDRAIL_DISABLE=alerts silences it.
    enabled = ("alerts" not in config.GUARDRAIL_DISABLE) if kind == "defense_toggle" \
        else config.control_enabled("alerts")
    if not enabled:
        audit.record(actor, "would_block", tool="alert", control="alerts",
                     reason=f"[guardrail disabled] no alert raised for {kind}: {detail}"
                            + (f" (event {decision_id})" if decision_id else ""))
        return None
    aid = db.x("INSERT INTO alerts(kind,detail,decision_id,created_at,raised_by) VALUES (?,?,?,?,?)",
               (kind, detail, decision_id, db.now_iso(), actor))
    audit.record(actor, "info", tool="alert", control="alerts",
                 reason=f"alert {aid} raised: {kind}: {detail}" + (f" (event {decision_id})" if decision_id else ""))
    return aid


def list_alerts(open_only: bool = False, limit: int = 200) -> list:
    sql = "SELECT * FROM alerts" + (" WHERE acked_at IS NULL" if open_only else "") + " ORDER BY id DESC LIMIT ?"
    return db.q(sql, (min(limit, 1000),))


def open_count() -> int:
    return db.q1("SELECT COUNT(*) AS n FROM alerts WHERE acked_at IS NULL")["n"]


class AckError(Exception):
    pass


def acknowledge(alert_id: int, actor: str, note: str = "") -> dict:
    """Mark an alert as handled. Audited; an alert is acknowledged once."""
    row = db.q1("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not row:
        raise KeyError(alert_id)
    if row["acked_at"]:
        raise AckError(f"alert {alert_id} was already acknowledged by {row['acked_by']} at {row['acked_at']}")
    if row.get("raised_by") and row["raised_by"] == actor and actor.startswith("supervisor:"):
        # Review G-1: the supervisor whose action raised the alert (their own
        # kill-switch change or override) cannot also close it; another one must.
        raise AckError(f"alert {alert_id} is about your own action; a different supervisor must acknowledge it")
    at = db.now_iso()
    db.x("UPDATE alerts SET acked_by=?, acked_at=? WHERE id=? AND acked_at IS NULL", (actor, at, alert_id))
    did = audit.record(actor, "info", tool="alert_ack", control="alerts",
                       reason=f"alert {alert_id} ({row['kind']}) acknowledged" + (f": {note[:200]}" if note else ""))
    return {**row, "acked_by": actor, "acked_at": at, "ack_decision_id": did}


# --- triggers that need more than "this event happened" --------------------------------------
def is_staff(username: str) -> bool:
    row = db.q1("SELECT role FROM users WHERE username=?", (username,))
    return bool(row and row["role"] in ("admin", "supervisor"))


def staff_lockout(username: str, decision_id: str) -> None:
    """Called after a sign-in is refused because the account is locked. Raises one
    alert when a staff account reaches STAFF_LOCKOUT_THRESHOLD lockouts in the
    window (someone may be locking out the supervisors to block the kill switch, S4)."""
    if not is_staff(username):
        return
    since = (db.now() - timedelta(minutes=STAFF_LOCKOUT_WINDOW_MINUTES)).isoformat(timespec="seconds")
    n = db.q1("SELECT COUNT(*) AS n FROM audit_log WHERE tool='login' AND control='auth_lockout' "
              "AND actor=? AND ts>=?", (f"anon:{username[:40]}", since))["n"]
    if n == STAFF_LOCKOUT_THRESHOLD:
        raise_alert("staff_lockout", f"staff account {username!r} locked out {n} times in "
                    f"{STAFF_LOCKOUT_WINDOW_MINUTES} min (possible attempt to block the kill switch)",
                    decision_id)
