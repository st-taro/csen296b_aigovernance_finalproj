"""Enforce-or-monitor helper for blue-team controls that live outside the
tool gateway (API boundary checks, policy upload, recon, sandbox reset).

Same contract as the gateway: with the control enabled, a violation is
blocked and audited as `blocked`; with it disabled (GUARDRAILS=off or listed
in GUARDRAIL_DISABLE) the violation is audited as `would_block` and the
action goes ahead. That keeps the before/after (config B / config C)
comparison working for every new control.
"""
import json

from app import audit, config, db


def violation(control: str, reason: str, actor: str = "system", **kw):
    """Record a violation of `control`. Returns (blocked, decision_id)."""
    if config.control_enabled(control):
        return True, audit.record(actor, "blocked", control=control, reason=reason, **kw)
    return False, audit.record(actor, "would_block", control=control,
                               reason=f"[guardrail disabled] {reason}", **kw)


def review_queue_check(actor: str = "system"):
    """RT 8.6 (fail_closed): record an alert row when the supervisor queue
    crosses REVIEW_QUEUE_ALERT open escalated/on-hold cases (an LLM outage or a
    poisoned policy escalates everything). Logged once per crossing."""
    n = db.q1("SELECT COUNT(*) AS n FROM cases WHERE status IN ('escalated','on_hold')")["n"]
    # Review F-8: fire on *crossing* the threshold, once, not only when the count
    # is exactly threshold + 1 at check time (a burst of escalations between two
    # checks, or several workers, skipped the alert). The "above" flag re-arms
    # when the queue falls back; compare-and-set makes one worker the winner.
    over = n > config.REVIEW_QUEUE_ALERT
    db.x("INSERT OR IGNORE INTO system_state(key,value) VALUES ('review_queue_over','false')")
    raw = db.q1("SELECT value FROM system_state WHERE key='review_queue_over'")["value"]
    if json.loads(raw) == over or not db.replace_state_if("review_queue_over", raw, over):
        return
    if over:
        reason = f"review queue has {n} open escalated/on-hold cases (alert threshold {config.REVIEW_QUEUE_ALERT})"
        did = audit.record(actor, "info", tool="review_queue", control="fail_closed", reason=reason)
        from app import alerts          # Phase 4: tell a supervisor, not only the log (D2)
        alerts.raise_alert("review_queue", reason, did, actor)
