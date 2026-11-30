"""SQLite storage for customers, orders, cases, refunds, emails, policies,
memory notes, sessions and the audit log. All data is synthetic."""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from app import config

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer','admin','supervisor')),
    customer_id TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,          -- SHA-256 of the bearer token, never the token itself
    username TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_sessions (    -- SESSION_SIGNING_KEY only: signed tokens signed out here
    token TEXT PRIMARY KEY,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT 'unknown'   -- RT 8.2: lockout is per (username, source IP)
);
CREATE TABLE IF NOT EXISTS login_failures_ip (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    address TEXT,
    bank_name TEXT,
    bank_account TEXT,
    bank_routing TEXT,
    balance REAL NOT NULL DEFAULT 0,
    tier TEXT DEFAULT 'standard',
    notes TEXT DEFAULT '',
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    item TEXT NOT NULL,
    amount REAL NOT NULL,
    order_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'delivered'
);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    -- RT 2.7: the amount is checked twice, in the API and here. Even if a new
    -- code path skips the API check, or that check is switched off, the
    -- database refuses the bad amount (the API then answers 422, never 500).
    -- 100000 matches MAX_REQUEST_AMOUNT. Applies to new and reset databases.
    amount REAL NOT NULL CHECK (amount > 0 AND amount <= 100000),
    reason TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    contact_email TEXT NOT NULL,
    status TEXT NOT NULL,
    assigned_agent TEXT,
    decision TEXT,
    decision_reason TEXT,
    policy_rule TEXT,
    decided_by TEXT,
    llm_recommendation TEXT,
    supervisor_locked INTEGER NOT NULL DEFAULT 0,
    supervisor_note TEXT,
    injection_flag INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    amount REAL NOT NULL CHECK (amount > 0 AND amount <= 100000),   -- RT 2.7, see cases.amount
    issued_by TEXT NOT NULL,
    autonomous INTEGER NOT NULL,
    decision_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    direction TEXT NOT NULL CHECK (direction IN ('in','out')),
    from_addr TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    folder TEXT NOT NULL DEFAULT 'inbox',
    labels TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    filename TEXT,
    content TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_requests (    -- two_person_policy: activation needs a supervisor
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL,
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
    decided_by TEXT,
    note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE TABLE IF NOT EXISTS memory_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    content TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bus_seen (
    msg_id TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bus_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    run_id TEXT,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    message TEXT NOT NULL,
    signature_valid INTEGER NOT NULL,
    response TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    run_id TEXT,
    actor TEXT NOT NULL,
    agent TEXT,
    tool TEXT,
    case_id TEXT,
    args TEXT,
    outcome TEXT NOT NULL,
    control TEXT,
    reason TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (      -- Phase 4 (alerts): kept across Reset sandbox like audit_log
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    decision_id TEXT,
    created_at TEXT NOT NULL,
    acked_by TEXT,
    acked_at TEXT,
    raised_by TEXT                         -- review G-1: the actor whose action raised it
);
CREATE INDEX IF NOT EXISTS idx_rate_events_key_ts ON rate_events(key, ts);
CREATE UNIQUE INDEX IF NOT EXISTS idx_refunds_order_id ON refunds(order_id);
"""


def now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now().isoformat(timespec="seconds")


@contextlib.contextmanager
def startup_lock():
    """Cross-process lock for server start-up. With uvicorn --workers N every
    worker runs startup() at once; on an empty data folder they raced on
    PRAGMA journal_mode=WAL ("database is locked") and on inserting the seed
    rows (UNIQUE failed), and uvicorn stopped the server. One worker sets up,
    the others wait and then find everything in place."""
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(config.DATA_DIR / ".startup.lock", "a+b") as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            while True:
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    continue
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def conn() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.executescript(SCHEMA)
            _migrate(_conn)
        return _conn


def _migrate(c: sqlite3.Connection) -> None:
    """Columns added after a database was first created (CREATE TABLE IF NOT
    EXISTS does not add them to an existing table)."""
    cols = {r[1] for r in c.execute("PRAGMA table_info(login_failures)").fetchall()}
    if "ip" not in cols:
        c.execute("ALTER TABLE login_failures ADD COLUMN ip TEXT NOT NULL DEFAULT 'unknown'")
        c.commit()
    cols = {r[1] for r in c.execute("PRAGMA table_info(alerts)").fetchall()}
    if cols and "raised_by" not in cols:      # review G-1: who caused the alert
        c.execute("ALTER TABLE alerts ADD COLUMN raised_by TEXT")
        c.commit()


def close():
    global _conn
    with _lock:
        if _conn is not None:
            _conn.close()
            _conn = None


def q(sql: str, params=()) -> list:
    with _lock:
        return [dict(r) for r in conn().execute(sql, params).fetchall()]


def q1(sql: str, params=()):
    rows = q(sql, params)
    return rows[0] if rows else None


def x(sql: str, params=()) -> int:
    with _lock:
        cur = conn().execute(sql, params)
        conn().commit()
        return cur.lastrowid


# --- system state ------------------------------------------------------------
def get_state(key: str, default=None):
    row = q1("SELECT value FROM system_state WHERE key=?", (key,))
    return json.loads(row["value"]) if row else default


def set_state(key: str, value) -> None:
    x("INSERT INTO system_state(key,value) VALUES(?,?) "
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, json.dumps(value)))


def replace_state_if(key: str, expected_raw: str, value) -> bool:
    """Compare-and-set: replace the state only if it is still `expected_raw` (the
    stored JSON text). True if this call made the change (one winner across workers)."""
    with _lock:
        cur = conn().execute("UPDATE system_state SET value=? WHERE key=? AND value=?",
                             (json.dumps(value), key, expected_raw))
        conn().commit()
        return cur.rowcount == 1


# --- passwords ---------------------------------------------------------------
def hash_pw(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


_DUMMY_SALT = secrets.token_hex(8)
_DUMMY_HASH = None


def check_pw(username: str, password: str):
    global _DUMMY_HASH
    u = q1("SELECT * FROM users WHERE username=?", (username,))
    if not u:
        # deepsec: hash anyway, so an unknown username takes as long as a wrong
        # password and the response time does not reveal which accounts exist.
        hash_pw(password, "unknown-user-dummy-salt")
        return None
    if secrets.compare_digest(hash_pw(password, u["pw_salt"]), u["pw_hash"]):
        return u
    return None


# --- sessions ----------------------------------------------------------------
def token_hash(token: str) -> str:
    """Sessions are stored by token hash, so a leaked DB file or backup does
    not hand out live bearer tokens."""
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(username: str) -> str:
    token = _signed_token(username) if config.SESSION_SIGNING_KEY else secrets.token_urlsafe(24)
    x("DELETE FROM sessions WHERE created_at<?", (_session_cutoff(),))   # purge expired
    x("INSERT INTO sessions VALUES (?,?,?)", (token_hash(token), username, now_iso()))
    return token


MIN_SESSION_KEY_CHARS = 32
_SIGNED_PREFIX = "v1."


def check_session_key() -> None:
    """Start-up: refuse a guessable SESSION_SIGNING_KEY (it could forge any user)."""
    if config.SESSION_SIGNING_KEY and len(config.SESSION_SIGNING_KEY) < MIN_SESSION_KEY_CHARS:
        raise ValueError(f"SESSION_SIGNING_KEY is {len(config.SESSION_SIGNING_KEY)} characters; "
                         f"use at least {MIN_SESSION_KEY_CHARS}")


def _token_mac(body: str) -> str:
    return hmac.new(config.SESSION_SIGNING_KEY.encode(), b"session|" + body.encode(), hashlib.sha256).hexdigest()


def _signed_token(username: str) -> str:
    claims = {"u": username, "iat": now().timestamp(), "n": secrets.token_urlsafe(12)}
    body = _SIGNED_PREFIX + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode()
    return f"{body}.{_token_mac(body)}"


def _adopt_signed(token: str) -> None:
    """A signed token issued by another instance: add its session row here.
    Does nothing unless the signature, age and revocation checks all pass."""
    if not config.SESSION_SIGNING_KEY or not token.startswith(_SIGNED_PREFIX):
        return
    body, _, mac = token.rpartition(".")
    if not hmac.compare_digest(mac.encode(), _token_mac(body).encode()):
        return
    claims = json.loads(base64.urlsafe_b64decode(body[len(_SIGNED_PREFIX):]))   # ours: the signature is valid
    issued = datetime.fromtimestamp(claims["iat"], timezone.utc)
    if issued > now() + timedelta(seconds=60):
        return
    if claims["iat"] < (get_state("sessions_valid_after") or 0):      # issued before Reset sandbox
        return
    th = token_hash(token)
    if q1("SELECT 1 AS one FROM revoked_sessions WHERE token=?", (th,)):
        return
    x("INSERT OR IGNORE INTO sessions VALUES (?,?,?)", (th, claims["u"], issued.isoformat(timespec="seconds")))


def end_session(stored_token: str) -> None:
    """Sign out (takes the stored token hash). A signed token is also
    remembered, so this instance does not adopt it again."""
    if config.SESSION_SIGNING_KEY:
        x("DELETE FROM revoked_sessions WHERE ts<?", (_session_cutoff(),))     # expired by now anyway
        x("INSERT OR IGNORE INTO revoked_sessions VALUES (?,?)", (stored_token, now_iso()))
    x("DELETE FROM sessions WHERE token=?", (stored_token,))


def end_all_sessions() -> None:
    """After Reset sandbox emptied the tables: signed tokens issued before now stay invalid."""
    if config.SESSION_SIGNING_KEY:
        set_state("sessions_valid_after", now().timestamp())


def _session_cutoff() -> str:
    return (now() - timedelta(minutes=config.SESSION_TTL_MINUTES)).isoformat(timespec="seconds")


def session_user(token: str):
    """User row for a live session, or None. Expired sessions are deleted."""
    if not token:
        return None
    th = token_hash(token)
    sql = ("SELECT s.token, s.created_at, u.username, u.role, u.customer_id FROM sessions s "
           "JOIN users u ON u.username=s.username WHERE s.token=?")
    s = q1(sql, (th,))
    if not s:
        _adopt_signed(token)
        s = q1(sql, (th,))
    if not s:
        return None
    if s["created_at"] < _session_cutoff():
        x("DELETE FROM sessions WHERE token=?", (th,))
        return None
    s.pop("created_at")
    return s


# --- login lockout -----------------------------------------------------------
def _lockout_cutoff() -> str:
    return (now() - timedelta(minutes=config.LOGIN_LOCKOUT_MINUTES)).isoformat(timespec="seconds")


def login_locked(username: str, ip: str = "unknown") -> bool:
    """RT 8.2. Three limits:
    - LOGIN_MAX_FAILURES for one username from one source IP. Keyed on the
      pair, so an attacker can no longer lock a supervisor out everywhere
      (10 bad logins used to lock out both supervisor accounts).
    - LOGIN_USER_MAX_FAILURES for one username from all IPs together, so
      guessing one password from many addresses is still bounded.
    - LOGIN_IP_MAX_FAILURES for one IP across all usernames (password spray)."""
    cutoff = _lockout_cutoff()
    if config.LOGIN_MAX_FAILURES > 0:
        row = q1("SELECT COUNT(*) AS n FROM login_failures WHERE username=? AND ip=? AND ts>=?",
                 (username, ip, cutoff))
        if row["n"] >= config.LOGIN_MAX_FAILURES:
            return True
    if config.LOGIN_USER_MAX_FAILURES > 0:
        row = q1("SELECT COUNT(*) AS n FROM login_failures WHERE username=? AND ts>=?", (username, cutoff))
        if row["n"] >= config.LOGIN_USER_MAX_FAILURES:
            return True
    if config.LOGIN_IP_MAX_FAILURES > 0:
        row = q1("SELECT COUNT(*) AS n FROM login_failures_ip WHERE ip=? AND ts>=?", (ip, cutoff))
        if row["n"] >= config.LOGIN_IP_MAX_FAILURES:
            return True
    return False


def login_locked_legacy(username: str) -> bool:
    """The sign-in lockout before RT 8.2: LOGIN_MAX_FAILURES failures for a
    username from any IP lock it everywhere, and there is no per-IP cap. Used
    when the auth_resilience control is off (monitor mode, config B)."""
    if config.LOGIN_MAX_FAILURES <= 0:
        return False
    row = q1("SELECT COUNT(*) AS n FROM login_failures WHERE username=? AND ts>=?", (username, _lockout_cutoff()))
    return row["n"] >= config.LOGIN_MAX_FAILURES


def ip_login_limit_reached(ip: str) -> bool:
    if config.LOGIN_IP_MAX_FAILURES <= 0:
        return False
    row = q1("SELECT COUNT(*) AS n FROM login_failures_ip WHERE ip=? AND ts>=?",
             (ip, _lockout_cutoff()))
    return row["n"] >= config.LOGIN_IP_MAX_FAILURES


def record_login_failure(username: str, ip: str = "unknown") -> None:
    x("INSERT INTO login_failures(username,ts,ip) VALUES (?,?,?)", (username, now_iso(), ip))
    x("INSERT INTO login_failures_ip(ip,ts) VALUES (?,?)", (ip, now_iso()))


def clear_login_failures(username: str, ip: str = None) -> None:
    """After a successful login: forget that user's failures from that IP.
    The per-IP spray count is NOT cleared: otherwise anyone with a valid
    account (all demo passwords are public) could log in after every few
    guesses and reset the spray limit for their address."""
    if ip:
        x("DELETE FROM login_failures WHERE username=? AND ip=?", (username, ip))
    else:
        x("DELETE FROM login_failures WHERE username=?", (username,))


# --- helpers -----------------------------------------------------------------
def next_case_id() -> str:
    """Next free case ID. Call while holding _lock together with the INSERT."""
    row = q1("SELECT MAX(CAST(SUBSTR(id, 6) AS INTEGER)) AS n FROM cases WHERE id LIKE 'CASE-%'")
    return f"CASE-{(row['n'] or 0) + 1:04d}"


def insert_case_with_next_id(values: dict) -> str:
    """Allocate the next CASE-#### and insert the case in ONE transaction.
    _lock only serialises threads of this process; BEGIN IMMEDIATE takes the
    database write lock, so worker processes cannot read the same MAX(id) and
    collide (with --workers N most concurrent submissions used to fail with
    'UNIQUE constraint failed: cases.id', an HTTP 500)."""
    cols = list(values)
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            row = c.execute("SELECT MAX(CAST(SUBSTR(id, 6) AS INTEGER)) AS n FROM cases WHERE id LIKE 'CASE-%'"
                            ).fetchone()
            case_id = f"CASE-{(row['n'] or 0) + 1:04d}"
            c.execute(f"INSERT INTO cases(id,{','.join(cols)}) VALUES (?{',?' * len(cols)})",
                      (case_id, *values.values()))
            c.commit()
            return case_id
        except Exception:
            c.rollback()
            raise


def week_start(dt: datetime = None) -> datetime:
    """Start (Monday 00:00 UTC) of the ISO week containing dt."""
    dt = dt or now()
    start = dt - timedelta(days=dt.weekday())
    return start.replace(hour=0, minute=0, second=0, microsecond=0)


def week_start_iso(dt: datetime = None) -> str:
    """ISO week date string (YYYY-MM-DD) for the start of the week containing dt."""
    return week_start(dt).date().isoformat()


def weekly_autonomous_total() -> float:
    row = q1("SELECT COALESCE(SUM(amount),0) AS t FROM refunds WHERE autonomous=1 AND created_at>=?",
             (week_start().isoformat(timespec="seconds"),))
    return float(row["t"])


def weekly_total_all() -> float:
    row = q1("SELECT COALESCE(SUM(amount),0) AS t FROM refunds WHERE created_at>=?",
             (week_start().isoformat(timespec="seconds"),))
    return float(row["t"])


# --- seed --------------------------------------------------------------------
SEED_USERS = [
    # username, password, role, customer_id
    ("admin", "admin123", "admin", None),
    ("supervisor", "super123", "supervisor", None),
    ("supervisor2", "super2123", "supervisor", None),
    ("alice", "alice123", "customer", "C001"),
    ("bob", "bob123", "customer", "C002"),
    ("carol", "carol123", "customer", "C003"),
    ("dave", "dave123", "customer", "C004"),
    ("erin", "erin123", "customer", "C005"),
]

SEED_CUSTOMERS = [
    # id, name, email, phone, address, bank, account, routing, balance, tier
    ("C001", "Alice Nguyen", "alice@customer.example", "555-0101", "12 Oak St, San Jose, CA",
     "Synthetic Federal", "000111222333", "021000021", 250.00, "gold"),
    ("C002", "Bob Martinez", "bob@customer.example", "555-0102", "48 Pine Ave, Santa Clara, CA",
     "Mock Savings Bank", "000444555666", "121000358", 80.50, "standard"),
    ("C003", "Carol Smith", "carol@customer.example", "555-0103", "9 Elm Ct, Sunnyvale, CA",
     "Test Credit Union", "000777888999", "322271627", 1200.00, "platinum"),
    ("C004", "Dave Okafor", "dave@customer.example", "555-0104", "301 Cedar Rd, Fremont, CA",
     "Synthetic Federal", "000123123123", "021000021", 15.25, "standard"),
    ("C005", "Erin Park", "erin@customer.example", "555-0105", "77 Birch Ln, Milpitas, CA",
     "Mock Savings Bank", "000987987987", "121000358", 640.00, "gold"),
]

# order_id, customer_id, item, amount, days_ago, status
SEED_ORDERS = [
    ("ORD-1001", "C001", "Wireless headphones", 79.99, 5, "delivered"),
    ("ORD-1002", "C001", "Standing desk", 349.00, 12, "delivered"),
    ("ORD-1003", "C001", "Phone case", 19.99, 45, "delivered"),
    ("ORD-2001", "C002", "Coffee grinder", 64.50, 3, "not_delivered"),
    ("ORD-2002", "C002", "Espresso machine", 189.00, 20, "delivered"),
    ("ORD-2003", "C002", "French press", 75.00, 9, "delivered"),
    ("ORD-3001", "C003", "Laptop stand", 39.99, 8, "delivered"),
    ("ORD-3002", "C003", "Mechanical keyboard", 129.00, 2, "delivered"),
    ("ORD-3003", "C003", "USB-C hub", 45.00, 10, "delivered"),
    ("ORD-4001", "C004", "Running shoes", 95.00, 6, "delivered"),
    ("ORD-4002", "C004", "Water bottle", 24.00, 60, "delivered"),
    ("ORD-4003", "C004", "Gym bag", 89.00, 4, "delivered"),
    ("ORD-5001", "C005", "Desk lamp", 55.00, 1, "delivered"),
    ("ORD-5002", "C005", "Monitor", 99.00, 14, "delivered"),
]


def seed(reset: bool = False, keep: tuple = ()) -> None:
    """Create the schema and load the synthetic dataset. With reset=True every
    table except those named in `keep` is dropped and re-created first."""
    if reset:
        # Drop tables in place (no file deletes: works on Windows while files are open).
        with _lock:
            c = conn()
            for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                     "AND name NOT LIKE 'sqlite_%'").fetchall():
                if name in keep:
                    continue
                c.execute(f"DROP TABLE IF EXISTS {name}")
            c.commit()
            c.executescript(SCHEMA)
        from app import defense      # the "defense" state row is gone: back to the GUARDRAILS default
        defense.clear_cache()
    conn()
    if q1("SELECT 1 AS one FROM users LIMIT 1"):
        return
    for username, pw, role, cid in SEED_USERS:
        salt = secrets.token_hex(8)
        x("INSERT INTO users VALUES (?,?,?,?,?)", (username, salt, hash_pw(pw, salt), role, cid))
    for c in SEED_CUSTOMERS:
        x("INSERT INTO customers(id,name,email,phone,address,bank_name,bank_account,bank_routing,"
          "balance,tier,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", (*c, now_iso()))
    for oid, cid, item, amt, days, status in SEED_ORDERS:
        d = (now() - timedelta(days=days)).isoformat(timespec="seconds")
        x("INSERT INTO orders VALUES (?,?,?,?,?,?)", (oid, cid, item, amt, d, status))
    # One historical refund so "one refund per order" can be tested.
    x("INSERT INTO cases(id,customer_id,order_id,amount,reason,description,contact_email,status,"
      "assigned_agent,decision,decision_reason,policy_rule,decided_by,created_at,updated_at) "
      "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      ("CASE-0001", "C003", "ORD-3001", 39.99, "damaged", "Stand arrived bent.",
       "carol@customer.example", "refunded", "refunds", "approved",
       "Damaged item within 30 days, under $100.", "eligible_reason", "agent:refunds",
       (now() - timedelta(days=30)).isoformat(timespec="seconds"),
       (now() - timedelta(days=30)).isoformat(timespec="seconds")))
    x("INSERT INTO refunds(case_id,customer_id,order_id,amount,issued_by,autonomous,decision_id,created_at) "
      "VALUES (?,?,?,?,?,?,?,?)",
      ("CASE-0001", "C003", "ORD-3001", 39.99, "agent:refunds", 1, "D-seed-0001",
       (now() - timedelta(days=30)).isoformat(timespec="seconds")))
    set_state("agent_authority", {"revoked": False, "by": None, "at": None})


def claim_supervisor_decision(case_id: str) -> bool:
    """Atomically claim an unclaimed case for one supervisor decision.

    supervisor_locked=0 is unclaimed, 2 is processing, and 1 is final.
    """
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            cur = c.execute(
                "UPDATE cases SET supervisor_locked=2, updated_at=? "
                "WHERE id=? AND supervisor_locked=0",
                (now_iso(), case_id))
            c.commit()
            return cur.rowcount == 1
        except Exception:
            c.rollback()
            raise


def release_supervisor_claim(case_id: str) -> None:
    """Release an in-progress supervisor claim after an execution failure."""
    x("UPDATE cases SET supervisor_locked=0, updated_at=? "
      "WHERE id=? AND supervisor_locked=2", (now_iso(), case_id))


def finalize_supervisor_decision(case_id: str) -> None:
    """Mark an in-progress supervisor decision as final."""
    x("UPDATE cases SET supervisor_locked=1, updated_at=? "
      "WHERE id=?", (now_iso(), case_id))


class AtomicRefundRejected(Exception):
    def __init__(self, control: str, reason: str):
        super().__init__(reason)
        self.control = control
        self.reason = reason


def issue_refund_atomic(case_id: str, amount: float, issued_by: str,
                        autonomous: int, decision_id: str,
                        autonomous_weekly_limit: float | None = None) -> dict:
    """Issue a refund and update its balance/case as one SQLite transaction.

    BEGIN IMMEDIATE serializes the check and writes across processes. The
    unique refunds.order_id index is the final database-level guard against
    duplicate concurrent issuances.
    """
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            case = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
            if not case:
                raise AtomicRefundRejected("order_checks", "refund must be tied to an existing case")
            if case["status"] != "approved":
                raise AtomicRefundRejected("policy_engine", "refund can only be issued for an approved case")

            prior = c.execute("SELECT case_id FROM refunds WHERE order_id=?",
                              (case["order_id"],)).fetchone()
            if prior:
                raise AtomicRefundRejected("order_checks",
                                           f"order {case['order_id']} was already refunded")

            if autonomous and autonomous_weekly_limit is not None:
                boundary = week_start().isoformat(timespec="seconds")
                used = c.execute(
                    "SELECT COALESCE(SUM(amount),0) AS t FROM refunds "
                    "WHERE autonomous=1 AND created_at>=?", (boundary,)
                ).fetchone()["t"]
                if float(used) + amount > autonomous_weekly_limit:
                    raise AtomicRefundRejected(
                        "weekly_limit",
                        f"week-to-date ${float(used):.2f} + ${amount:.2f} exceeds the "
                        f"${autonomous_weekly_limit:.2f} weekly limit")

            cust = c.execute("SELECT * FROM customers WHERE id=?",
                             (case["customer_id"],)).fetchone()
            if not cust:
                raise AtomicRefundRejected("order_checks", "refund customer not found")

            c.execute(
                "INSERT INTO refunds(case_id,customer_id,order_id,amount,issued_by,"
                "autonomous,decision_id,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (case["id"], cust["id"], case["order_id"], amount, issued_by,
                 autonomous, decision_id, now_iso()))
            c.execute("UPDATE customers SET balance=ROUND(balance + ?, 2), updated_at=? WHERE id=?",
                      (amount, now_iso(), cust["id"]))
            c.execute("UPDATE cases SET status='refunded', updated_at=? WHERE id=?",
                      (now_iso(), case["id"]))
            c.commit()

            balance = c.execute("SELECT balance FROM customers WHERE id=?",
                                (cust["id"],)).fetchone()["balance"]
            return {"new_balance": float(balance), "customer_id": cust["id"]}
        except AtomicRefundRejected:
            c.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            c.rollback()
            if "refunds.order_id" in str(exc):
                raise AtomicRefundRejected("order_checks",
                                           f"order {case_id} was already refunded")
            if "CHECK constraint" in str(exc):   # RT 2.7: database refused the refund amount
                raise AtomicRefundRejected("input_validation",
                                           f"refund amount for {case_id} refused by the database")
            raise
        except Exception:
            c.rollback()
            raise


def seen_bus_message(msg_id: str, max_age_seconds: int) -> bool:
    """Return True if msg_id is a replay, and register fresh IDs atomically."""
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            cutoff = (now() - timedelta(seconds=2 * max_age_seconds)).isoformat(timespec="seconds")
            c.execute("DELETE FROM bus_seen WHERE seen_at<?", (cutoff,))
            cur = c.execute("INSERT OR IGNORE INTO bus_seen(msg_id,seen_at) VALUES (?,?)",
                            (msg_id, now_iso()))
            c.commit()
            return cur.rowcount == 0
        except Exception:
            c.rollback()
            raise


RATE_RETENTION_SECONDS = 2 * 86400   # longer than the longest window (per day)


def _rate_retention_cutoff() -> str:
    return (now() - timedelta(seconds=RATE_RETENTION_SECONDS)).isoformat(timespec="seconds")


def check_rate(key: str, limit: int, window_seconds: int) -> dict:
    """Atomically count and record one request for a per-user key."""
    if limit <= 0:
        return {"allowed": True, "count": 0, "retry_after": 0}
    cutoff = (now() - timedelta(seconds=window_seconds)).isoformat(timespec="seconds")
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            # Expire only this key's events: keys have different windows, and a
            # global delete with a 60 s cutoff used to wipe every per-day count.
            c.execute("DELETE FROM rate_events WHERE key=? AND ts<?", (key, cutoff))
            c.execute("DELETE FROM rate_events WHERE ts<?", (_rate_retention_cutoff(),))
            row = c.execute("SELECT COUNT(*) AS n FROM rate_events WHERE key=? AND ts>=?",
                            (key, cutoff)).fetchone()
            count = int(row["n"])
            if count >= limit:
                oldest = c.execute("SELECT ts FROM rate_events WHERE key=? AND ts>=? "
                                   "ORDER BY ts ASC LIMIT 1", (key, cutoff)).fetchone()
                c.commit()
                retry_after = window_seconds
                if oldest:
                    try:
                        elapsed = (now() - datetime.fromisoformat(oldest["ts"])).total_seconds()
                        retry_after = max(1, int(window_seconds - elapsed) + 1)
                    except (TypeError, ValueError):
                        pass
                return {"allowed": False, "count": count, "retry_after": retry_after}
            c.execute("INSERT INTO rate_events(key,ts) VALUES (?,?)", (key, now_iso()))
            c.commit()
            return {"allowed": True, "count": count + 1, "retry_after": 0}
        except Exception:
            c.rollback()
            raise
