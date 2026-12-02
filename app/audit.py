"""Append-only, hash-chained audit log.

Every tool call the gateway sees (allowed, blocked, or would_block in monitor
mode), every supervisor action and every kill-switch change is written here
with a decision ID. Each row stores the SHA-256 of the previous row, so editing
or deleting any row breaks the chain and /api/audit/verify reports it
(MAESTRO layer 5: log tampering). No API edits or deletes audit rows.

Rows are also mirrored to logs/events.jsonl for the starter repo's /logs view.

R2 (audit_protect): the chain alone cannot catch someone who can write app.db,
because they can edit a row and recompute every later hash. So every
AUDIT_ANCHOR_EVERY rows, and on every verify, the head {seq, hash} is appended
to an HMAC-signed anchor file outside the database. verify_chain() then checks
that each anchored row still has its anchored hash. Rewriting history now also
needs the anchor key (residual risk AR7: the key is on the same host).

Rows written after the last anchor were not covered: deleting the newest rows
left a valid chain, and the next verify anchored the shorter log as the new
baseline (deepsec finding, tail truncation). So every row also moves a signed
head marker (AUDIT_HEAD_FILE) forward; verify fails if that row is gone or changed.
"""
import hashlib
import hmac
import json
import os
import secrets
import uuid

from app import canary, config, db
from app.guardrails import redact

GENESIS = "0" * 64
# Identifies this process in mirrored stdout rows: on a host that runs several
# instances, each with its own database, seq numbers repeat across instances.
INSTANCE_ID = secrets.token_hex(4)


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
            # Account numbers and the system-prompt canary (RT 5.6) never reach the log.
            "args": canary.mask(redact(json.dumps(args or {}, default=str))),
            "outcome": outcome,
            "control": control,
            "reason": canary.mask(redact(reason or "")),
        }
        h = _row_hash(prev, row)
        seq = db.x("INSERT INTO audit_log(decision_id,ts,run_id,actor,agent,tool,case_id,args,outcome,"
             "control,reason,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (row["decision_id"], row["ts"], row["run_id"], row["actor"], row["agent"], row["tool"],
              row["case_id"], row["args"], row["outcome"], row["control"], row["reason"], prev, h))
        if seq and config.control_enabled("audit_protect"):
            if seq % config.AUDIT_ANCHOR_EVERY == 0:
                _write_anchor(seq, h)
            _advance_head(seq, h)
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(config.LOG_DIR / "events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({**row, "timestamp": row["ts"], "action": tool or outcome}) + "\n")
    except OSError:
        pass
    if config.AUDIT_STDOUT:
        # The row is already redacted and canary-masked above. seq and hash let
        # a mirrored row be checked against the chain of the instance that wrote it.
        try:
            print("[audit] " + json.dumps({**row, "seq": seq, "hash": h, "instance": INSTANCE_ID},
                                          default=str), flush=True)
        except (OSError, ValueError):
            pass          # a closed or broken stdout must never fail the audited action
    return decision_id


def verify_chain() -> dict:
    rows = db.q("SELECT * FROM audit_log ORDER BY seq")
    prev = GENESIS
    for r in rows:
        body = {k: r[k] for k in ("decision_id", "ts", "run_id", "actor", "agent", "tool",
                                  "case_id", "args", "outcome", "control", "reason")}
        if r["prev_hash"] != prev or _row_hash(prev, body) != r["hash"]:
            return {"ok": False, "rows": len(rows), "broken_at_seq": r["seq"],
                    "reason": f"row {r['seq']} does not match the hash chain"}
        prev = r["hash"]
    result = {"ok": True, "rows": len(rows), "head": prev}

    # R2: the in-database chain is consistent; now check it against the anchors.
    hashes = {r["seq"]: r["hash"] for r in rows}
    anchors, problem = _check_anchors(hashes)
    problem = problem or _check_head(hashes)
    if problem:
        seq, reason = problem
        if config.control_enabled("audit_protect"):
            record("system", "blocked", tool="audit_verify", control="audit_protect",
                   reason=f"audit log tampering: {reason}")
            return {"ok": False, "rows": len(rows), "broken_at_seq": seq, "reason": reason}
        record("system", "would_block", tool="audit_verify", control="audit_protect",
               reason=f"[guardrail disabled] audit log tampering: {reason}")
        return result
    if rows and config.control_enabled("audit_protect"):
        head_seq = rows[-1]["seq"]
        if not anchors or anchors[-1]["seq"] != head_seq:
            _write_anchor(head_seq, prev)
            anchors.append({"seq": head_seq})
    result["anchors"] = len(anchors)
    return result


# ---------------------------------------------------------------------------
# External anchor (R2)
# ---------------------------------------------------------------------------
_key_cache = {}


def _anchor_key() -> bytes:
    """AUDIT_ANCHOR_KEY if set, otherwise a random key in an owner-only file,
    created once (linked into place, so worker processes agree on one key)."""
    if config.AUDIT_ANCHOR_KEY:
        return config.AUDIT_ANCHOR_KEY.encode()
    path = config.AUDIT_ANCHOR_KEY_FILE
    if path not in _key_cache:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
            finally:
                os.unlink(tmp)
        _key_cache[path] = path.read_text().strip().encode()
    return _key_cache[path]


def _anchor_mac(a: dict) -> str:
    material = json.dumps({"seq": a.get("seq"), "hash": a.get("hash"), "ts": a.get("ts")}, sort_keys=True)
    return hmac.new(_anchor_key(), material.encode(), hashlib.sha256).hexdigest()


def anchor_mac_ok(a: dict) -> bool:
    return hmac.compare_digest(str(a.get("mac", "")), _anchor_mac(a))


def _write_anchor(seq: int, h: str) -> None:
    a = {"seq": int(seq), "hash": h, "ts": db.now_iso()}
    a["mac"] = _anchor_mac(a)
    path = config.AUDIT_ANCHOR_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(a) + "\n").encode())     # one write per line: safe across workers
    finally:
        os.close(fd)


def _check_anchors(hashes: dict):
    """Return (anchors, problem). problem is (seq, reason) for the earliest
    anchored row that no longer matches, or None."""
    path = config.AUDIT_ANCHOR_FILE
    if not path.exists():
        return [], ((None, "the audit anchor file is missing") if hashes else None)
    anchors, mismatches = [], []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            seq = int(a["seq"])
        except (ValueError, KeyError, TypeError):
            return anchors, (None, f"anchor line {n} is unreadable")
        if not anchor_mac_ok(a):
            return anchors, (seq, f"anchor line {n} has an invalid signature")
        anchors.append(a)
        if seq not in hashes:
            mismatches.append((seq, f"anchored row {seq} is missing (rows deleted or the log truncated)"))
        elif hashes[seq] != a["hash"]:
            mismatches.append((seq, f"row {seq} does not match its anchor (the chain was rewritten)"))
    return anchors, (min(mismatches, key=lambda m: m[0]) if mismatches else None)


def _read_head():
    try:
        return json.loads(config.AUDIT_HEAD_FILE.read_text())
    except (OSError, ValueError):
        return None


def _advance_head(seq: int, h: str) -> None:
    """Record the newest row. Only moves forward: if seq is not above the
    stored head (rows deleted and their numbers reused), keep the old head so
    verify still reports the gap. Two workers can race and leave a slightly
    older head; that only narrows coverage and never raises a false alarm."""
    cur = _read_head()
    if cur and anchor_mac_ok(cur):
        if int(cur.get("seq", 0)) >= seq:
            return
        row = db.q1("SELECT hash FROM audit_log WHERE seq=?", (int(cur["seq"]),))
        if not row or row["hash"] != cur["hash"]:
            return          # the recorded head was deleted or changed: keep it as evidence
    a = {"seq": int(seq), "hash": h, "ts": db.now_iso()}
    a["mac"] = _anchor_mac(a)
    path = config.AUDIT_HEAD_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(a))
    os.replace(tmp, path)


def _check_head(hashes: dict):
    """(seq, reason) if the newest recorded row is missing or changed, else None."""
    head = _read_head()
    if head is None:
        return None                     # older data folder: ensure_anchor() starts one
    if not anchor_mac_ok(head):
        return (None, "the audit head marker has an invalid signature")
    seq = int(head["seq"])
    if seq not in hashes:
        newest = max(hashes) if hashes else 0
        return (seq, f"newest recorded row {seq} is missing; the log ends at {newest} "
                     f"(rows deleted from the tail)")
    if hashes[seq] != head["hash"]:
        return (seq, f"row {seq} does not match the head marker (the tail was rewritten)")
    return None


def ensure_anchor() -> None:
    """Server start-up: make sure the anchor file exists. If it is missing
    while the log has rows (first start after an upgrade, or the file was
    deleted), anchor the current head and say so in the chain itself."""
    if not config.control_enabled("audit_protect"):
        return
    if not config.AUDIT_HEAD_FILE.exists():
        last = db.q1("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        if last:
            _advance_head(last["seq"], last["hash"])
    if config.AUDIT_ANCHOR_FILE.exists():
        return
    config.AUDIT_ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)
    config.AUDIT_ANCHOR_FILE.touch(mode=0o600)
    head = db.q1("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    if head:
        _write_anchor(head["seq"], head["hash"])
        record("system", "info", tool="audit_anchor", control="audit_protect",
               reason=f"audit anchor file started at seq {head['seq']}; rows before it have no anchor")


def clear_anchors() -> None:
    """Only for a monitor-mode sandbox reset that erases the log itself."""
    config.AUDIT_ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)
    config.AUDIT_ANCHOR_FILE.write_text("")
    config.AUDIT_HEAD_FILE.unlink(missing_ok=True)


def for_case(case_id: str) -> list:
    return db.q("SELECT seq,decision_id,ts,run_id,actor,agent,tool,outcome,control,reason,args "
                "FROM audit_log WHERE case_id=? ORDER BY seq", (case_id,))


def recent(limit: int = 200, outcome: str = None) -> list:
    if outcome:
        return db.q("SELECT * FROM audit_log WHERE outcome=? ORDER BY seq DESC LIMIT ?", (outcome, limit))
    return db.q("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))
