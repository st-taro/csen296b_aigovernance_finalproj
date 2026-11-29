"""Security alerts (Phase 4, control: alerts).

Security events were already audited, but nobody was told, so detection and
containment time could not be measured. Each trigger below raises one alert
row that points at the audit row (decision ID) behind it; supervisors see and
acknowledge alerts on their dashboard. Alerts are kept across sandbox resets,
like the audit log.

Triggers (blueteam/blue_team.md): clamped or rejected policy upload; >= 3
lockouts of a staff account in 15 min; any kill-switch change; review-queue
high-water mark; failed /api/audit/verify; a supervisor approval overriding
an engine deny.
"""
from datetime import timedelta

from app import audit, config, db


def raise_alert(kind: str, detail: str, decision_id: str = None):
    """Create one alert. With the control off (monitor mode) no alert is
    created and a would_block row records that one would have been."""
    if not config.control_enabled("alerts"):
        audit.record("system", "would_block", tool="alerts", control="alerts",
                     reason=f"[guardrail disabled] alert not raised: {kind}: {detail}"[:500])
        return None
    return db.x("INSERT INTO alerts(kind, detail, decision_id, created_at) VALUES (?,?,?,?)",
                (kind, detail[:500], decision_id, db.now_iso()))


def list_alerts(limit: int = 200) -> list:
    return db.q("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))


def acknowledge(alert_id: int, actor: str) -> str:
    """Mark an alert as seen. Returns 'ok', 'missing' or 'already'."""
    row = db.q1("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not row:
        return "missing"
    if row["acked_at"]:
        return "already"
    db.x("UPDATE alerts SET acked_by=?, acked_at=? WHERE id=? AND acked_at IS NULL", (actor, db.now_iso(), alert_id))
    audit.record(actor, "info", tool="alert_ack", control="alerts",
                 reason=f"acknowledged alert {alert_id} ({row['kind']}, decision {row['decision_id']})")
    return "ok"


def staff_lockout_check(username: str, decision_id: str):
    """>= 3 lockouts (refused logins on a locked account, audited as
    auth_lockout) of an admin or supervisor account in 15 min: one alert, at
    the 3rd."""
    user = db.q1("SELECT role FROM users WHERE username=?", (username,))
    if not user or user["role"] not in ("admin", "supervisor"):
        return
    since = (db.now() - timedelta(minutes=15)).isoformat(timespec="seconds")
    n = db.q1("SELECT COUNT(*) AS n FROM audit_log WHERE control='auth_lockout' AND actor=? AND ts>=?",
              (f"anon:{username[:40]}", since))["n"]
    if n == 3:
        raise_alert("staff_lockouts", f"staff account '{username}' hit {n} lockouts in 15 min", decision_id)
