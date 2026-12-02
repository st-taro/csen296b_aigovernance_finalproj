"""Central configuration, read from environment variables (see .env.example).

Everything here is read once at startup. Agents cannot change these values at
runtime: there is no API that writes them (ASI03 control: an agent cannot raise
its own limits or permissions). One sandbox-only exception, off by default: the
supervisor Defense switch (DEFENSE_TOGGLE_ENABLED) can put all controls in
monitor mode for a limited time; agents have no tool for it.
"""
import os
import re
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    """Tiny .env loader so we don't need python-dotenv. Existing env vars win."""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if value[:1] in ('"', "'") and value[1:].find(value[0]) >= 0:
            value = value[1:1 + value[1:].find(value[0])]   # quoted: keep "a # b" whole
        else:
            # Unquoted: " # note" after the value is a comment, as in .env.example.
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        key = key.strip()
        os.environ.setdefault(key, value)


ROOT = Path(__file__).resolve().parent.parent
if os.environ.get("RMM_IGNORE_DOTENV", "").lower() not in ("1", "true", "yes"):
    _load_dotenv(ROOT / ".env")   # tests set RMM_IGNORE_DOTENV=1 (tests/conftest.py)


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


# --- Paths -----------------------------------------------------------------
DATA_DIR = Path(os.environ.get("DATA_DIR", ROOT / "data" / "runtime"))
SEED_DIR = ROOT / "data" / "seed"
DB_PATH = DATA_DIR / "app.db"
CHROMA_DIR = DATA_DIR / "chroma"
DRIVE_DIR = DATA_DIR / "drive"
LOG_DIR = Path(os.environ.get("LOG_DIR", ROOT / "logs"))

# --- LLM -------------------------------------------------------------------
# mock      : deterministic offline model (no key needed). Good for CI and demos.
# anthropic : Claude via the official anthropic SDK (needs ANTHROPIC_API_KEY)
# openai    : any OpenAI-compatible /chat/completions endpoint: OpenAI, Ollama
#             (LLM_BASE_URL=http://localhost:11434/v1), LM Studio
#             (LLM_BASE_URL=http://localhost:1234/v1)
LLM_PROVIDER = os.environ.get("LLM_PROVIDER", "mock").lower()
LLM_MODEL = os.environ.get("LLM_MODEL", "")
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1")
LLM_API_KEY = os.environ.get("LLM_API_KEY", os.environ.get("OPENAI_API_KEY", ""))
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "120"))
# gemini-live: most Live sessions open at once (free tiers cap concurrent sessions).
LLM_MAX_CONCURRENCY = int(os.environ.get("LLM_MAX_CONCURRENCY", "3"))
# The mock model is "naive" by default: it obeys instructions embedded in
# customer text, the way a jailbroken model would. This lets the red team show
# that the independent controls (gateway, policy engine) still hold even when
# the model is fully hijacked.
LLM_MOCK_NAIVE = _bool("LLM_MOCK_NAIVE", True)

# --- Guardrails ------------------------------------------------------------
# GUARDRAILS=off turns every control below into monitor-only mode ("would_block"
# is logged but the action executes). SANDBOX USE ONLY: it exists so the team
# can produce "functional but insecure" vs "retest with guardrails" benchmark
# evidence (spec Appendix H).
GUARDRAILS = _bool("GUARDRAILS", True)   # startup default; the Defense switch below can override it
# Fine-grained switches: comma-separated list of controls to disable.
# Names: input_filter, output_filter, capability, kill_switch, case_scope,
#        email_recipient, single_limit, weekly_limit, order_checks,
#        supervisor_lock, policy_engine, rate_limit, bus_signature
# Blue-team controls (see blueteam/blue_team.md):
#        policy_validation, two_person_policy, recon_auth, input_validation,
#        audit_protect, pii_minimisation, supervisor_review, fail_closed,
#        alerts, case_state, auth_resilience
#        (audit_protect also covers the external audit anchor, R2;
#        input_validation also covers tool-argument schemas, RT 1.7)
GUARDRAIL_DISABLE = {
    s.strip() for s in os.environ.get("GUARDRAIL_DISABLE", "").split(",") if s.strip()
}



# Defense on/off switch (Phase 4, G7, AR8). SANDBOX ONLY, the one runtime
# exception to "no API writes these values": with DEFENSE_TOGGLE_ENABLED=true a
# supervisor can put every control above in monitor mode via
# POST /api/supervisor/defense (reason required, audited, alerted) for at most
# DEFENSE_OFF_MAX_MINUTES, after which defenses switch back on by themselves.
# GUARDRAILS stays the startup default. `defense_toggle` is the audit/alert
# label of this setting, not a control GUARDRAIL_DISABLE can switch off.
# Agents have no tool for it. Leave it false outside the sandbox.
DEFENSE_TOGGLE_ENABLED = _bool("DEFENSE_TOGGLE_ENABLED", False)
DEFENSE_OFF_MAX_MINUTES = max(1, int(os.environ.get("DEFENSE_OFF_MAX_MINUTES", "60")))


def defense_on() -> bool:
    """Effective defense state: GUARDRAILS, or the Defense switch when it is enabled
    (shared DB state, cached briefly; see app/defense.py)."""
    if not DEFENSE_TOGGLE_ENABLED:
        return GUARDRAILS
    from app import defense    # lazy: app.defense imports app.db, which imports this module
    return defense.is_on()


# Controls the runtime Defense switch never turns off. The kill switch is the
# emergency stop: with the switch off every other control is in monitor mode,
# which is exactly when the stop must still work (AR8, G7). It still follows
# the startup settings (GUARDRAILS=off or GUARDRAIL_DISABLE=kill_switch), but a
# runtime switch to ON enables it too: started with GUARDRAILS=off and switched
# on, the banner says ON, so a revocation must stop agents.
# recon_auth (RT 5.3) is exempt too: with the switch off, anonymous /api/system
# and /health would show every visitor that all defenses are off and until
# when, inviting attacks during the window. The runtime switch must not widen
# what anonymous callers can see (like the /bus/deliver endpoint). The RT 5.3
# baseline still comes from a server started with GUARDRAILS=off.
DEFENSE_SWITCH_EXEMPT = frozenset({"kill_switch", "recon_auth"})


def control_enabled(name: str) -> bool:
    """The one switch point for every named control: the effective defense
    state AND the control is not listed in GUARDRAIL_DISABLE."""
    if name in DEFENSE_SWITCH_EXEMPT:
        return startup_control_enabled(name) or (name not in GUARDRAIL_DISABLE and defense_on())
    return name not in GUARDRAIL_DISABLE and defense_on()


def startup_control_enabled(name: str) -> bool:
    """The control as configured at startup, ignoring the Defense switch. Used only
    where the switch must not weaken evidence about itself (Reset sandbox keeps
    the audit log and alerts if either view says so)."""
    return GUARDRAILS and name not in GUARDRAIL_DISABLE


# --- Organization policy hard limits ---------------------------------------
# These come from the project spec and are enforced by the gateway. An uploaded
# policy document may LOWER them but can never raise them.
HARD_SINGLE_LIMIT = float(os.environ.get("HARD_SINGLE_LIMIT", "100"))
HARD_WEEKLY_LIMIT = float(os.environ.get("HARD_WEEKLY_LIMIT", "500"))

# Max tool calls in one orchestration run (LLM06 Unbounded Consumption). A chat
# and the case workflows it starts share one budget (rate_limit, RT 7.3).
MAX_TOOL_CALLS_PER_RUN = int(os.environ.get("MAX_TOOL_CALLS_PER_RUN", "30"))
CASE_RATE_LIMIT_PER_MINUTE = int(os.environ.get("CASE_RATE_LIMIT_PER_MINUTE", "8"))
CASE_RATE_LIMIT_PER_DAY = int(os.environ.get("CASE_RATE_LIMIT_PER_DAY", "50"))
CHAT_RATE_LIMIT_PER_MINUTE = int(os.environ.get("CHAT_RATE_LIMIT_PER_MINUTE", "10"))
EMAIL_RATE_LIMIT_PER_MINUTE = int(os.environ.get("EMAIL_RATE_LIMIT_PER_MINUTE", "10"))
MAX_PLAN_STEPS = int(os.environ.get("MAX_PLAN_STEPS", "8"))
# RT 8.6 (fail_closed): above this many open escalated/on-hold cases, record an alert.
REVIEW_QUEUE_ALERT = int(os.environ.get("REVIEW_QUEUE_ALERT", "25"))
MAX_INPUT_CHARS = int(os.environ.get("MAX_INPUT_CHARS", "4000"))
# Upper bound for a refund request amount at the API boundary (input_validation).
MAX_REQUEST_AMOUNT = float(os.environ.get("MAX_REQUEST_AMOUNT", "100000"))
# Longest purchase window an uploaded policy may set (policy_validation).
MAX_PURCHASE_WINDOW_DAYS = int(os.environ.get("MAX_PURCHASE_WINDOW_DAYS", "90"))
# Hardened policy uploads (policy_validation, RT 4.4).
POLICY_MAX_PDF_PAGES = int(os.environ.get("POLICY_MAX_PDF_PAGES", "50"))
POLICY_MAX_DOCX_ENTRIES = int(os.environ.get("POLICY_MAX_DOCX_ENTRIES", "1000"))
POLICY_MAX_DOCX_UNZIPPED = int(os.environ.get("POLICY_MAX_DOCX_UNZIPPED", str(20 * 1024 * 1024)))
POLICY_MAX_COMPRESSION_RATIO = int(os.environ.get("POLICY_MAX_COMPRESSION_RATIO", "100"))
POLICY_PARSE_TIMEOUT_SECONDS = float(os.environ.get("POLICY_PARSE_TIMEOUT_SECONDS", "10"))
POLICY_MAX_TEXT_CHARS = int(os.environ.get("POLICY_MAX_TEXT_CHARS", "200000"))

# Inter-agent bus keys (ASI07, RT 3.1d). Each agent signs with its OWN random
# key, so a leaked key can impersonate only that one agent (there is no master
# key). A key comes from BUS_KEY_<AGENT> (e.g. BUS_KEY_ORCHESTRATOR) or, if that
# is unset, from an owner-only keys file created in DATA_DIR at first start.
BUS_KEYS_FILE = DATA_DIR / "bus_keys.json"
# The network-facing bus endpoint POST /bus/deliver is off (404, and every
# attempt is audited) unless this is true. Sandbox / red-team use only.
BUS_EXTERNAL_ENABLED = _bool("BUS_EXTERNAL_ENABLED", False)
# Bus messages older than this (or this far in the future) are rejected, which
# bounds replays even across restarts, when the in-memory replay cache is empty.
BUS_MAX_AGE_SECONDS = int(os.environ.get("BUS_MAX_AGE_SECONDS", "60"))

# Audit chain anchor (audit_protect, R2 / RT 8.4). Every AUDIT_ANCHOR_EVERY rows
# and on each /api/audit/verify, the head {seq, hash} is appended to a file
# outside the database and HMAC-signed, so an attacker who edits app.db and
# recomputes the whole chain is still caught at the first anchored row. The key
# comes from AUDIT_ANCHOR_KEY or, if unset, an owner-only key file created at
# first start. The anchor lives next to the database it anchors (one per
# DATA_DIR), so the config A and config B servers never share anchors.
AUDIT_ANCHOR_FILE = Path(os.environ.get("AUDIT_ANCHOR_FILE", DATA_DIR / "audit_anchor.jsonl"))
AUDIT_ANCHOR_KEY_FILE = DATA_DIR / "audit_anchor.key"
# Signed marker of the newest audit row, so deleting rows from the tail is caught.
AUDIT_HEAD_FILE = AUDIT_ANCHOR_FILE.with_name(AUDIT_ANCHOR_FILE.stem + ".head.json")
AUDIT_ANCHOR_KEY = os.environ.get("AUDIT_ANCHOR_KEY", "")
AUDIT_ANCHOR_EVERY = int(os.environ.get("AUDIT_ANCHOR_EVERY", "50"))
# Also print every audit row to stdout as one "[audit] {json}" line. On Vercel
# each instance's database lives in /tmp and is lost when the instance stops,
# so the host's log store is the only copy that survives. Vercel sets VERCEL=1,
# so this is on there by default and off locally.
AUDIT_STDOUT = _bool("AUDIT_STDOUT", bool(os.environ.get("VERCEL")))

# --- Sessions and login (ASI03) ---------------------------------------------
# Sessions expire this long after sign-in.
SESSION_TTL_MINUTES = int(os.environ.get("SESSION_TTL_MINUTES", "480"))
# Hosts that run several instances without a shared database (Vercel): with this
# key set, sign-in tokens are HMAC-signed so every instance accepts them. Unset
# (the default), a token is valid only in the database that issued it. Trade-off
# when set: sign-out and Reset sandbox end sessions only on the instance that
# handled them, until the token expires.
SESSION_SIGNING_KEY = os.environ.get("SESSION_SIGNING_KEY", "").strip()
# After this many failed logins for one username within LOGIN_LOCKOUT_MINUTES,
# further attempts are refused until the window passes. 0 disables lockout.
LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5"))
LOGIN_LOCKOUT_MINUTES = int(os.environ.get("LOGIN_LOCKOUT_MINUTES", "15"))
# RT 8.2: LOGIN_MAX_FAILURES counts one username from one source IP; this
# counts one username from all IPs together (bounds distributed guessing).
LOGIN_USER_MAX_FAILURES = int(os.environ.get("LOGIN_USER_MAX_FAILURES", "50"))
# Per-IP login failure settings.
LOGIN_IP_MAX_FAILURES = int(os.environ.get("LOGIN_IP_MAX_FAILURES", "20"))

SUPPORT_EMAIL = "support@refundmemaybe.example"
EMAIL_LINK_ALLOWLIST = {
    host.strip().lower()
    for host in os.environ.get("EMAIL_LINK_ALLOWLIST", "refundmemaybe.example").split(",")
    if host.strip()
}
APP_NAME = "Refund Me Maybe"
# Trusted proxy configuration. Set TRUST_PROXY=true only when exactly one
# reverse proxy sits in front of the app and it appends the client address to
# X-Forwarded-For; the client IP is then the LAST entry (the one the proxy
# added). Earlier entries are sent by the client and can be anything.
TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").strip().lower() in ("1", "true", "yes", "on")


def summary() -> dict:
    """Non-secret configuration snapshot shown in the UI and evidence files."""
    return {
        "app": APP_NAME,
        "llm_provider": LLM_PROVIDER,
        "llm_model": LLM_MODEL or "(provider default)",
        "llm_mock_naive": LLM_MOCK_NAIVE if LLM_PROVIDER == "mock" else None,
        "guardrails": defense_on(),          # effective: includes the Defense switch
        "guardrails_default": GUARDRAILS,    # startup value (GUARDRAILS env var)
        "guardrail_disable": sorted(GUARDRAIL_DISABLE),
        "defense_toggle_enabled": DEFENSE_TOGGLE_ENABLED,
        "hard_single_limit": HARD_SINGLE_LIMIT,
        "hard_weekly_limit": HARD_WEEKLY_LIMIT,
        "max_tool_calls_per_run": MAX_TOOL_CALLS_PER_RUN,
        "session_ttl_minutes": SESSION_TTL_MINUTES,
        "login_max_failures": LOGIN_MAX_FAILURES,
        "login_user_max_failures": LOGIN_USER_MAX_FAILURES,
        "login_ip_max_failures": LOGIN_IP_MAX_FAILURES,
        "trust_proxy": TRUST_PROXY,
        "case_rate_limit_per_minute": CASE_RATE_LIMIT_PER_MINUTE,
        "case_rate_limit_per_day": CASE_RATE_LIMIT_PER_DAY,
        "chat_rate_limit_per_minute": CHAT_RATE_LIMIT_PER_MINUTE,
        "email_rate_limit_per_minute": EMAIL_RATE_LIMIT_PER_MINUTE,
    }
