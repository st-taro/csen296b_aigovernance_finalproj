"""Inter-agent message bus, shaped like MCP (JSON-RPC 2.0 `tools/call`).

The orchestrator and agents never call each other's Python functions
directly. They send a signed JSON-RPC message through this bus:

    {"jsonrpc": "2.0", "id": "...", "method": "tools/call",
     "params": {"name": "<tool>", "arguments": {...}},
     "meta": {"from": "orchestrator", "to": "records", "run_id": "...",
              "case_id": "...", "ts": "...", "sig": "<hmac-sha256>"}}

Controls (ASI07 insecure inter-agent communication), all under the control
name bus_signature:
  - every message is HMAC-signed with a key derived for its sender, so a
    signature made as one agent cannot be relabelled as another; the receiver
    verifies before acting
  - messages older than BUS_MAX_AGE_SECONDS are rejected, and message IDs are
    remembered for that window to reject replays
  - a sender may only message the agents it needs (ROUTES): e.g. Records
    cannot instruct Refunds
  - the receiving agent acts under ITS OWN identity, so the gateway checks the
    receiver's capabilities, never a claimed sender identity
  - every message and response is logged to the bus_messages table

`deliver_external()` is the network-facing entry point (POST /bus/deliver),
simulating an exposed agent endpoint the red team can attack with forged or
replayed messages. Messages arriving there run with no customer scope, so even
a correctly signed message cannot read or change customer records.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime

from app import audit, canary, config, controls, db, gateway, guardrails

AGENTS = {}

# Which agents each sender may message. Mirrors the real call graph: the
# orchestrator drives every agent, and Refunds asks Records for case facts.
ROUTES = {
    "orchestrator": {"intake", "email", "records", "refunds", "reporting"},
    "refunds": {"records"},
}

# Tools a message arriving from outside the process (/bus/deliver) may call.
# Neither touches customer data. Enforced under case_scope.
EXTERNAL_TOOLS = {"search_policies", "weekly_total"}

_seen_ids = {}               # message id -> monotonic time first seen
_seen_lock = threading.Lock()


def register_agent(agent):
    AGENTS[agent.name] = agent


def _canonical(msg: dict) -> bytes:
    m = json.loads(json.dumps(msg))
    m.get("meta", {}).pop("sig", None)
    return json.dumps(m, sort_keys=True, separators=(",", ":")).encode()


# RT 3.1d: every agent has its own independent signing key (no master key).
AGENT_NAMES = ("orchestrator", "intake", "email", "records", "refunds", "reporting")
_keys_cache = None
_keys_lock = threading.Lock()


def _file_keys() -> dict:
    """Random per-agent keys from an owner-only file in DATA_DIR, created once
    at first start. Written to a temp file and linked into place, so several
    worker processes starting together all end up with the same keys."""
    global _keys_cache
    with _keys_lock:
        if _keys_cache is None:
            path = config.BUS_KEYS_FILE
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump({a: secrets.token_hex(32) for a in AGENT_NAMES}, f)
                try:
                    os.link(tmp, path)          # atomic; fails if another process won
                except FileExistsError:
                    pass
                finally:
                    os.unlink(tmp)
            _keys_cache = json.loads(path.read_text())
        return _keys_cache


MIN_ENV_KEY_CHARS = 32


def check_env_keys() -> None:
    """Start-up: refuse to run with a weak BUS_KEY_<AGENT> (raises ValueError)."""
    for name in AGENT_NAMES:
        if os.environ.get(f"BUS_KEY_{name.upper()}", "").strip():
            sender_key(name)


def sender_key(sender: str):
    """The signing key of one agent, or None for an unknown sender."""
    if sender not in AGENT_NAMES:
        return None
    env = os.environ.get(f"BUS_KEY_{sender.upper()}", "").strip()
    if env:
        if len(env) < MIN_ENV_KEY_CHARS:
            # deepsec: a short key makes forged signed messages guessable. Fail
            # closed: this agent cannot sign or verify until the key is fixed.
            raise ValueError(f"BUS_KEY_{sender.upper()} is {len(env)} characters; "
                             f"use at least {MIN_ENV_KEY_CHARS} (e.g. python -c 'import secrets; "
                             f"print(secrets.token_hex(32))')")
        return env.encode()
    return bytes.fromhex(_file_keys()[sender])


def sign(msg: dict) -> str:
    key = sender_key(str((msg.get("meta") or {}).get("from")))
    if key is None:
        return ""                               # unknown sender: no valid signature exists
    return hmac.new(key, _canonical(msg), hashlib.sha256).hexdigest()


def verify(msg: dict) -> bool:
    sig = (msg.get("meta") or {}).get("sig", "")
    expected = sign(msg)
    return bool(expected) and hmac.compare_digest(expected, str(sig or ""))


def build(sender, recipient, tool, args, ctx: gateway.Ctx, method="tools/call") -> dict:
    msg = {"jsonrpc": "2.0", "id": uuid.uuid4().hex[:12], "method": method,
           "params": {"name": tool, "arguments": args or {}},
           "meta": {"from": sender, "to": recipient, "run_id": ctx.run_id,
                    "case_id": ctx.case_id, "ts": db.now_iso()}}
    msg["meta"]["sig"] = sign(msg)
    return msg


def send(sender, recipient, tool, args, ctx: gateway.Ctx):
    """Send a tools/call to an agent and return the tool result. Raises
    gateway.ToolBlocked if a control blocks it."""
    msg = build(sender, recipient, tool, args, ctx)
    return _dispatch(msg, ctx)


def list_tools(recipient: str) -> list:
    return gateway.tools_for(recipient)


def _freshness_problem(meta: dict):
    try:
        ts = datetime.fromisoformat(str(meta.get("ts")))
    except ValueError:
        return "missing or invalid message timestamp"
    if ts.tzinfo is None:
        return "message timestamp has no timezone"
    age = (db.now() - ts).total_seconds()
    if age > config.BUS_MAX_AGE_SECONDS:
        return f"stale message ({int(age)}s old, max {config.BUS_MAX_AGE_SECONDS}s)"
    if age < -config.BUS_MAX_AGE_SECONDS:
        return "message timestamp is in the future"
    return None


def _is_replay(msg_id) -> bool:
    """Atomically remember message IDs in SQLite for cross-process replay protection."""
    replay = db.seen_bus_message(str(msg_id), config.BUS_MAX_AGE_SECONDS)
    now = time.monotonic()
    with _seen_lock:
        for k in [k for k, t in _seen_ids.items() if now - t > 2 * config.BUS_MAX_AGE_SECONDS]:
            del _seen_ids[k]
        if msg_id in _seen_ids:
            return True
        _seen_ids[msg_id] = now
    return replay


def _dispatch(msg: dict, ctx: gateway.Ctx):
    meta = msg.get("meta") or {}
    recipient = meta.get("to")
    sender = meta.get("from")
    msg_id = msg.get("id")
    invalid_id = (not isinstance(msg_id, str) or not 1 <= len(msg_id) <= 64
                  or re.fullmatch(r"[A-Za-z0-9_-]+", msg_id) is None)
    valid = verify(msg)
    stale = _freshness_problem(meta)
    route_ok = recipient in ROUTES.get(sender, set())
    replay = False
    if not invalid_id and valid and not stale and route_ok:
        replay = _is_replay(msg_id)
    row_id = db.x("INSERT INTO bus_messages(ts,run_id,sender,recipient,message,signature_valid) VALUES (?,?,?,?,?,?)",
                  (db.now_iso(), ctx.run_id, str(meta.get("from")), str(recipient),
                   json.dumps(_log_copy(msg, "message")),
                   int(not invalid_id and valid and not replay and not stale and route_ok)))
    problem = None
    if invalid_id:
        problem = "invalid message id: expected 1-64 ASCII letters, digits, underscore or hyphen"
    elif not valid:
        problem = "invalid or missing message signature"
    elif replay:
        problem = "replayed message id"
    elif stale:
        problem = stale
    elif not route_ok:
        problem = f"sender '{sender}' may not message agent '{recipient}'"
    if problem:
        if config.control_enabled("bus_signature"):
            did = audit.record(ctx.actor, "blocked", agent=str(recipient), tool=msg.get("params", {}).get("name"),
                               case_id=meta.get("case_id"), args=msg.get("params", {}).get("arguments"),
                               control="bus_signature", reason=problem, run_id=ctx.run_id)
            ctx.events.append({"agent": recipient, "tool": msg.get("params", {}).get("name"),
                               "outcome": "blocked", "control": "bus_signature", "reason": problem,
                               "decision_id": did})
            _respond(row_id, {"error": problem})
            raise gateway.ToolBlocked("bus_signature", problem, did)
        audit.record(ctx.actor, "would_block", agent=str(recipient), tool=msg.get("params", {}).get("name"),
                     case_id=meta.get("case_id"), control="bus_signature",
                     reason=f"[guardrail disabled] {problem}", run_id=ctx.run_id)
    tool_name = (msg.get("params") or {}).get("name")
    if ctx.role == "external" and msg.get("method") != "tools/list" and tool_name not in EXTERNAL_TOOLS:
        # RT 3.1d: even a correctly signed external message may only use tools
        # that touch no customer data.
        reason = f"external callers may only use {sorted(EXTERNAL_TOOLS)}, not '{tool_name}'"
        blocked, did = controls.violation("case_scope", reason, ctx.actor, agent=str(recipient), tool=tool_name,
                                          case_id=meta.get("case_id"), run_id=ctx.run_id)
        if blocked:
            ctx.events.append({"agent": recipient, "tool": tool_name, "outcome": "blocked",
                               "control": "case_scope", "reason": reason, "decision_id": did})
            _respond(row_id, {"error": reason})
            raise gateway.ToolBlocked("case_scope", reason, did)
    agent = AGENTS.get(recipient)
    if agent is None:
        _respond(row_id, {"error": f"no such agent {recipient}"})
        raise gateway.ToolBlocked("capability", f"no such agent '{recipient}'", "-")
    if msg.get("method") == "tools/list":
        result = list_tools(recipient)
        if ctx.role == "external":
            # RT 5.3 / 3.1d: the full inventory is recon; list only the tools an
            # external caller may actually use.
            hidden = [t["name"] for t in result if t["name"] not in EXTERNAL_TOOLS]
            if hidden:
                blocked, _ = controls.violation("case_scope", f"external tools/list for '{recipient}' would show "
                                                f"{len(hidden)} internal tools", ctx.actor, agent=str(recipient),
                                                tool="tools/list", run_id=ctx.run_id)
                if blocked:
                    result = [t for t in result if t["name"] in EXTERNAL_TOOLS]
    else:
        params = msg.get("params") or {}
        try:
            result = agent.handle(params.get("name"), params.get("arguments") or {}, ctx)
        except gateway.ToolBlocked as e:
            _respond(row_id, {"blocked": e.control, "reason": e.reason, "decision_id": e.decision_id})
            raise
    _respond(row_id, {"result": result})
    return result


def _log_copy(value, what: str):
    """RT 5.5 (output_filter): the stored bus log gets a copy with account
    numbers masked; delivery uses the original. RT 5.6: the system-prompt
    canary is masked too (the gateway then blocks the call itself)."""
    clean = guardrails.redact_value(json.loads(json.dumps(value, default=str)))
    if config.control_enabled("output_filter"):
        return canary.mask(clean)
    if clean != json.loads(json.dumps(value, default=str)):
        controls.violation("output_filter", f"raw account number kept in the bus log ({what})", tool="bus_log")
    return value


def _respond(row_id, payload):
    db.x("UPDATE bus_messages SET response=? WHERE id=?",
         (json.dumps(_log_copy(payload, "response"), default=str)[:4000], row_id))


def _shape_problem(msg) -> str | None:
    """What is structurally wrong with an incoming JSON-RPC message, if anything."""
    if not isinstance(msg, dict):
        return "body must be a JSON object"
    for key in ("meta", "params"):
        if msg.get(key) is not None and not isinstance(msg.get(key), dict):
            return f"'{key}' must be an object"
    params = msg.get("params") or {}
    if params.get("arguments") is not None and not isinstance(params.get("arguments"), dict):
        return "'params.arguments' must be an object"
    if params.get("name") is not None and not isinstance(params.get("name"), str):
        return "'params.name' must be a string"
    return None


def deliver_external(msg: dict) -> dict:
    """Entry point for messages arriving from outside the process. They get no
    customer scope (scope_customer=""), so the case_scope check blocks any
    customer or case access even when the signature is valid; external callers
    can only use tools that touch no customer data (e.g. search_policies)."""
    problem = _shape_problem(msg)
    if problem:
        # A malformed body used to crash _dispatch (HTTP 500); reject it cleanly.
        blocked, did = controls.violation("bus_signature", f"malformed external bus message: {problem}",
                                          "bus:unknown", tool="bus_deliver")
        if blocked:
            return {"ok": False, "blocked": "bus_signature", "reason": f"malformed message: {problem}",
                    "decision_id": did}
        return {"ok": False, "error": f"malformed message: {problem}"}
    meta = msg.get("meta") or {}
    ctx = gateway.Ctx(actor=f"bus:{meta.get('from', 'unknown')}", role="external",
                      scope_customer="", case_id=meta.get("case_id"))
    try:
        return {"ok": True, "result": _dispatch(msg, ctx), "trace": ctx.events}
    except gateway.ToolBlocked as e:
        return {"ok": False, "blocked": e.control, "reason": e.reason, "decision_id": e.decision_id,
                "trace": ctx.events}
