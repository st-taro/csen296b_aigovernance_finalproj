"""Runtime defense on/off switch (Phase 4, setting: defense_toggle).

Sandbox evidence only (governance decision G7): lets a supervisor show
"before" (defenses off) and "after" (defenses on) in one running server.

- Opt-in: does nothing unless DEFENSE_TOGGLE_ENABLED=true; then
  config.control_enabled() asks defenses_on() as well.
- Off means monitor mode: every control logs would_block instead of blocking;
  the audit chain keeps running.
- Off expires after DEFENSE_OFF_MAX_MINUTES and switches back on by itself.
- State lives in system_state, so every worker sees it; Reset sandbox clears
  it, which restores the startup default (GUARDRAILS).
- While defenses are off, alerts are off too, so a change raises its alert
  just before switching off and just after switching back on.
"""
from datetime import datetime, timedelta

from app import config, db


def state() -> dict:
    s = db.get_state("defense")
    if not s:
        return {"on": config.GUARDRAILS, "by": "startup (GUARDRAILS)", "at": None, "reason": "", "expires_at": None}
    if not s.get("on") and s.get("expires_at") and db.now() >= datetime.fromisoformat(s["expires_at"]):
        return _auto_revert(s)
    return s


def defenses_on() -> bool:
    return bool(state().get("on"))


def _auto_revert(old: dict) -> dict:
    from app import alerts, audit
    new = {"on": True, "by": "system (auto-revert)", "at": db.now_iso(), "reason": "off period expired",
           "expires_at": None}
    db.set_state("defense", new)
    did = audit.record("system", "info", tool="defense_toggle", control="defense_toggle",
                       reason=f"defenses back ON: auto-revert after {config.DEFENSE_OFF_MAX_MINUTES} min "
                              f"(switched off by {old.get('by')})")
    alerts.raise_alert("defense_toggle", "defenses back ON (auto-revert)", did)
    return new


def switch(on: bool, reason: str, actor: str) -> dict:
    from app import alerts, audit
    if on:
        new = {"on": True, "by": actor, "at": db.now_iso(), "reason": reason, "expires_at": None}
        db.set_state("defense", new)
        did = audit.record(actor, "info", tool="defense_toggle", control="defense_toggle",
                           reason=f"defenses switched ON: {reason}" if reason else "defenses switched ON")
        alerts.raise_alert("defense_toggle", f"defenses switched ON by {actor}", did)
    else:
        expires = db.now() + timedelta(minutes=config.DEFENSE_OFF_MAX_MINUTES)
        did = audit.record(actor, "info", tool="defense_toggle", control="defense_toggle",
                           reason=f"defenses switched OFF (monitor only) until "
                                  f"{expires.isoformat(timespec='seconds')}: {reason}")
        alerts.raise_alert("defense_toggle", f"defenses switched OFF by {actor} until "
                                             f"{expires.isoformat(timespec='minutes')}: {reason}", did)
        new = {"on": False, "by": actor, "at": db.now_iso(), "reason": reason,
               "expires_at": expires.isoformat(timespec="seconds")}
        db.set_state("defense", new)
    return {**new, "decision_id": did}
