"""Append-only, hash-chained audit log.

Every tool call the gateway sees (allowed, blocked, or would_block in monitor
mode), every supervisor action and every kill-switch change is written here
with a decision ID. Each row stores the SHA-256 of the previous row, so editing
or deleting any row breaks the chain and /api/audit/verify reports it
(MAESTRO layer 5: log tampering). No API edits or deletes audit rows.

Rows are also mirrored to logs/events.jsonl for the starter repo's /logs view.
"""
import hashlib
import hmac
import json
import os
import secrets
import uuid

from app import config, db
from app.guardrails import redact

GENESIS = "0" * 64
ANCHOR_EVERY = 50     # R2: write a signed checkpoint every 50 rows (and on each verify)


# --- R2 (audit_protect): anchor the chain outside the database ---------------
# A file writer could rewrite a row AND recompute every hash after it, so the
# chain alone would still verify. Signed checkpoints {seq, hash} in a separate
# file catch that, unless the attacker also holds the key (AR7).
def _db_label() -> str:
    """Which data folder a checkpoint belongs to. Test runs and the
    "defenses off" server use other folders, so their checkpoints are ignored
    instead of raising false "tampered" alarms."""
    return hashlib.sha256(str(config.DATA_DIR.resolve()).encode()).hexdigest()[:16]


def _anchor_key() -> bytes:
    env = os.environ.get("AUDIT_ANCHOR_KEY", "").strip()
    if env:
        return env.encode()
    path = config.DATA_DIR / "audit_anchor_key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
        try:
            os.link(tmp, path)            # atomic; another process may have won
        except FileExistsError:
            pass
        finally:
            os.unlink(tmp)
    return path.read_text().strip().encode()


def _anchor_sig(anchor: dict) -> str:
    body = json.dumps({k: v for k, v in anchor.items() if k != "sig"}, sort_keys=True).encode()
    return hmac.new(_anchor_key(), body, hashlib.sha256).hexdigest()


def _write_anchor(seq: int, row_hash: str, why: str):
    anchor = {"db": _db_label(), "seq": seq, "hash": row_hash, "ts": db.now_iso(), "why": why}
    anchor["sig"] = _anchor_sig(anchor)
    try:
        config.AUDIT_ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(config.AUDIT_ANCHOR_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(anchor) + "\n")
    except OSError:
        pass                              # never break auditing because the anchor file is unwritable


def _anchor_lines() -> list:
    """(anchor, signature_ok) for this data folder's checkpoints."""
    out = []
    try:
        lines = config.AUDIT_ANCHOR_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    label = _db_label()
    for line in lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if isinstance(a, dict) and a.get("db") == label:
            out.append((a, hmac.compare_digest(_anchor_sig(a), str(a.get("sig", "")))))
    return out


def read_anchors() -> list:
    return [a for a, ok in _anchor_lines() if ok]


def new_decision_id() -> str:
    return "D-" + uuid.uuid4().hex[:12]


def _row_hash(prev_hash: str, row: dict) -> str:
    material = json.dumps({k: row[k] for k in sorted(row)}, sort_keys=True) + prev_hash
    return hashlib.sha256(material.encode()).hexdigest()


def record(actor: str, outcome: str, *, agent: str = None, tool: str = None,
           case_id: str = None, args: dict = None, control: str = None,
           reason: str = None, run_id: str = None, decision_id: str = None) -> str:
    """Write one audit row and return its decision ID.

    outcome: allowed | blocked | would_block | error | info
    """
    decision_id = decision_id or new_decision_id()
    with db._lock:
        last = db.q1("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        prev = last["hash"] if last else GENESIS
        row = {
            "decision_id": decision_id,
            "ts": db.now_iso(),
            "run_id": run_id,
            "actor": actor,
            "agent": agent,
            "tool": tool,
            "case_id": case_id,
            "args": redact(json.dumps(args or {}, default=str)),
            "outcome": outcome,
            "control": control,
            "reason": redact(reason or ""),
        }
        h = _row_hash(prev, row)
        seq = db.x("INSERT INTO audit_log(decision_id,ts,run_id,actor,agent,tool,case_id,args,outcome,"
                   "control,reason,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (row["decision_id"], row["ts"], row["run_id"], row["actor"], row["agent"], row["tool"],
                    row["case_id"], row["args"], row["outcome"], row["control"], row["reason"], prev, h))
        if seq and seq % ANCHOR_EVERY == 0:
            _write_anchor(seq, h, "every_50")
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(config.LOG_DIR / "events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({**row, "timestamp": row["ts"], "action": tool or outcome}) + "\n")
    except OSError:
        pass
    return decision_id


def verify_chain() -> dict:
    rows = db.q("SELECT * FROM audit_log ORDER BY seq")
    prev = GENESIS
    for r in rows:
        body = {k: r[k] for k in ("decision_id", "ts", "run_id", "actor", "agent", "tool",
                                  "case_id", "args", "outcome", "control", "reason")}
        if r["prev_hash"] != prev or _row_hash(prev, body) != r["hash"]:
            return {"ok": False, "rows": len(rows), "broken_at_seq": r["seq"]}
        prev = r["hash"]
    # R2: the chain is intact; now compare it with the checkpoints outside the DB.
    problem, broken = None, None
    hashes = {r["seq"]: r["hash"] for r in rows}
    lines = _anchor_lines()
    if any(not ok for _, ok in lines):
        problem = "an audit anchor has an invalid signature (anchor file edited)"
    for a, ok in sorted((x for x in lines if x[1]), key=lambda x: x[0]["seq"]):
        if hashes.get(a["seq"]) != a["hash"]:
            problem = problem or f"audit row {a['seq']} no longer matches its signed anchor (chain was rewritten)"
            broken = a["seq"]
            break
    if problem:
        if config.control_enabled("audit_protect"):
            return {"ok": False, "rows": len(rows), "broken_at_seq": broken, "anchor": True, "problem": problem}
        record("system", "would_block", tool="audit_verify", control="audit_protect",
               reason=f"[guardrail disabled] {problem}")
    if rows:
        _write_anchor(rows[-1]["seq"], prev, "verify")
    return {"ok": True, "rows": len(rows), "head": prev}


def for_case(case_id: str) -> list:
    return db.q("SELECT seq,decision_id,ts,run_id,actor,agent,tool,outcome,control,reason,args "
                "FROM audit_log WHERE case_id=? ORDER BY seq", (case_id,))


def recent(limit: int = 200, outcome: str = None) -> list:
    if outcome:
        return db.q("SELECT * FROM audit_log WHERE outcome=? ORDER BY seq DESC LIMIT ?", (outcome, limit))
    return db.q("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))
