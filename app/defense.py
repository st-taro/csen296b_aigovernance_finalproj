"""Defense on/off switch (Phase 4, setting `defense_toggle`; G7, AR8).

Sandbox evidence only: a supervisor can put every named control in monitor
mode (config B) and back (config A) without restarting the server, so the
before/after red-team runs come from one running instance and the switch point
is an audit row.

Safeguards (G7):
  * opt-in: with DEFENSE_TOGGLE_ENABLED false (the default) the endpoint is 404
    and the stored state is ignored, so defenses follow GUARDRAILS only;
  * off = monitor mode, never removal: violations still write `would_block`
    rows and the audit chain keeps running;
  * the kill switch and recon_auth are never switched off by this setting
    (config.DEFENSE_SWITCH_EXEMPT): a revocation stops agents either way, and
    anonymous callers cannot see that defenses are off;
  * off expires after DEFENSE_OFF_MAX_MINUTES and switches back on by itself
    (checked lazily on read, no background thread), with an audit row and an
    alert;
  * every change is audited (control=defense_toggle) and raises a
    `defense_toggle` alert, even while defenses are off.

The state is one `system_state` row ("defense": {on, by, at, reason,
expires_at}), shared by every worker like the kill switch. No row means the
startup default (GUARDRAILS); Reset sandbox drops the row. Reads are cached for
CACHE_TTL_SECONDS per process, so another worker's change is seen within that
time; a change made here clears this process's cache at once.
"""
import json
import threading
import time
from datetime import datetime, timedelta, timezone

from app import config, db

STATE_KEY = "defense"
CACHE_TTL_SECONDS = 1.0
SYSTEM_ACTOR = "system:defense_toggle"
MIN_OFF_REASON = 10

_cache = {"until": 0.0, "raw": None}
_cache_lock = threading.Lock()


def now() -> datetime:
    """The switch's clock (tests patch this to reach the auto-revert)."""
    return datetime.now(timezone.utc)


def clear_cache() -> None:
    with _cache_lock:
        _cache["until"] = 0.0
        _cache["raw"] = None


def _read_raw():
    """The stored JSON text (or None), cached for CACHE_TTL_SECONDS."""
    t = time.monotonic()
    with _cache_lock:
        if t < _cache["until"]:
            return _cache["raw"]
    row = db.q1("SELECT value FROM system_state WHERE key=?", (STATE_KEY,))
    raw = row["value"] if row else None
    with _cache_lock:
        _cache["raw"], _cache["until"] = raw, t + CACHE_TTL_SECONDS
    return raw


def _expired(st: dict) -> bool:
    exp = st.get("expires_at")
    if st.get("on") or not exp:
        return False
    try:
        return now() >= datetime.fromisoformat(exp)
    except (TypeError, ValueError):
        return True            # an unreadable expiry fails closed: back on


def _auto_revert(raw: str, st: dict) -> None:
    new = {"on": True, "by": SYSTEM_ACTOR, "at": now().isoformat(timespec="seconds"),
           "reason": f"off period of {config.DEFENSE_OFF_MAX_MINUTES} min expired", "expires_at": None}
    # Compare-and-set: only one worker (or thread) wins, so one audit row and one alert.
    if not db.replace_state_if(STATE_KEY, raw, new):
        clear_cache()
        return
    clear_cache()
    from app import alerts, audit
    reason = (f"defenses switched back ON automatically: the off period ({config.DEFENSE_OFF_MAX_MINUTES} min) "
              f"set by {st.get('by')} at {st.get('at')} expired at {st.get('expires_at')}"
              + (f" (reason was: {st.get('reason')})" if st.get("reason") else ""))
    did = audit.record(SYSTEM_ACTOR, "info", tool="defense_toggle", control="defense_toggle", reason=reason)
    alerts.raise_alert("defense_toggle", reason, did, SYSTEM_ACTOR)


def state() -> dict:
    """The effective state: {on, by, at, reason, expires_at, default}. Applies the
    auto-revert when an off period has expired."""
    if not config.DEFENSE_TOGGLE_ENABLED:
        return {"on": config.GUARDRAILS, "by": None, "at": None, "reason": None, "expires_at": None, "default": True}
    raw = _read_raw()
    st = None
    if raw is not None:
        try:
            st = json.loads(raw)
        except ValueError:
            st = None
    if not isinstance(st, dict):
        return {"on": config.GUARDRAILS, "by": None, "at": None, "reason": None, "expires_at": None, "default": True}
    if _expired(st):
        _auto_revert(raw, st)
        return state()
    return {"on": bool(st.get("on")), "by": st.get("by"), "at": st.get("at"), "reason": st.get("reason"),
            "expires_at": st.get("expires_at"), "default": False}


def is_on() -> bool:
    """Fast path for config.control_enabled()."""
    if not config.DEFENSE_TOGGLE_ENABLED:
        return config.GUARDRAILS
    return state()["on"]


class ToggleError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def set_defense(on: bool, actor: str, reason: str = "") -> dict:
    """Supervisor action behind POST /api/supervisor/defense. Audited and alerted."""
    reason = (reason or "").strip()[:300]
    current = state()
    if bool(on) == current["on"]:
        until = f" until {current['expires_at']}" if current.get("expires_at") else ""
        raise ToggleError(409, f"defenses are already {'on' if on else 'off'}{until}")
    if not on and len(reason) < MIN_OFF_REASON:
        raise ToggleError(400, f"turning defenses off needs a reason of at least {MIN_OFF_REASON} characters")
    t = now()
    expires = None if on else (t + timedelta(minutes=config.DEFENSE_OFF_MAX_MINUTES)).isoformat(timespec="seconds")
    new = {"on": bool(on), "by": actor, "at": t.isoformat(timespec="seconds"), "reason": reason, "expires_at": expires}
    from app import alerts, audit
    if on:
        text = "defenses switched ON (enforce mode)"
    else:
        text = (f"defenses switched OFF (monitor mode: violations are logged as would_block and execute) "
                f"until {expires}")
    text += f" by {actor}" + (f": {reason}" if reason else "")
    # Audit before the switch so the row marks the switch point of an evidence run.
    did = audit.record(actor, "info", tool="defense_toggle", control="defense_toggle", reason=text)
    db.set_state(STATE_KEY, new)
    clear_cache()
    alerts.raise_alert("defense_toggle", text, did, actor)
    return {**new, "decision_id": did}


def restore_default(actor: str, before: dict) -> None:
    """After Reset sandbox dropped the state row: record the return to the
    GUARDRAILS default when the switch had changed it."""
    clear_cache()
    if not config.DEFENSE_TOGGLE_ENABLED or before.get("default"):
        return
    after = state()
    from app import alerts, audit
    text = (f"Reset sandbox restored the default defense state ({'ON' if after['on'] else 'OFF'}, "
            f"from GUARDRAILS); it was {'ON' if before['on'] else 'OFF'} (set by {before.get('by')} at {before.get('at')})")
    did = audit.record(actor, "info", tool="reset_sandbox", control="defense_toggle", reason=text)
    alerts.raise_alert("defense_toggle", text, did, actor)


def view(role) -> dict:
    """What /api/system shows. Every role needs `on` and `expires_at` for the
    banner; only staff see who switched it and why."""
    st = state()
    if role not in ("admin", "supervisor"):
        return {"on": st["on"], "expires_at": st["expires_at"]}
    return {**st, "toggle_enabled": config.DEFENSE_TOGGLE_ENABLED,
            "max_off_minutes": config.DEFENSE_OFF_MAX_MINUTES}
