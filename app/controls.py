"""Enforce-or-monitor helper for blue-team controls that live outside the
tool gateway (API boundary checks, policy upload, recon, sandbox reset).

Same contract as the gateway: with the control enabled, a violation is
blocked and audited as `blocked`; with it disabled (GUARDRAILS=off or listed
in GUARDRAIL_DISABLE) the violation is audited as `would_block` and the
action goes ahead. That keeps the before/after (config B / config C)
comparison working for every new control.
"""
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
    if n == config.REVIEW_QUEUE_ALERT + 1:
        did = audit.record(actor, "info", tool="review_queue", control="fail_closed",
                           reason=f"review queue has {n} open escalated/on-hold cases (alert threshold "
                                  f"{config.REVIEW_QUEUE_ALERT})")
        from app import alerts
        alerts.raise_alert("review_queue", f"{n} open escalated/on-hold cases (threshold {config.REVIEW_QUEUE_ALERT})", did)
