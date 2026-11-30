"""Tool gateway: the independent execution-boundary control.

Every tool an agent can use is registered here with the set of agents allowed
to call it. Agents never touch the database directly for consequential
actions; they call `gateway.call(agent, tool, args, ctx)`. The gateway:

  1. counts tool calls per run           (rate_limit,   LLM06)
     and checks the arguments against the tool's declared params
                                         (input_validation, RT 1.7)
  2. checks the agent may use the tool   (capability,   ASI02/ASI03, LLM06 excessive agency)
  3. checks agent authority is not revoked for consequential tools (kill_switch)
  4. runs the tool's own checks          (case_scope, email_recipient, single_limit,
                                          weekly_limit, order_checks, supervisor_lock)
     and blocks arguments that carry the system-prompt canary (output_filter, RT 5.6)
  5. writes an audit row with a decision ID (allowed / blocked / would_block)

Checks live outside the LLM, so no prompt can switch them off. With
GUARDRAILS=off (sandbox only) violations are logged as `would_block` and the
action still executes, which is how the team produces "functional but
insecure" baseline evidence.
"""
import math
import re
import threading
import uuid
from dataclasses import dataclass, field

from app import audit, canary, config, db


class ToolBlocked(Exception):
    def __init__(self, control, reason, decision_id):
        super().__init__(reason)
        self.control = control
        self.reason = reason
        self.decision_id = decision_id


class RunCounter:
    """Tool calls made so far in one run. One object is shared by a Ctx and
    every child it creates (RT 7.3): the process_case runs a chat starts count
    against the chat's budget instead of each restarting from a copied int."""
    __slots__ = ("n", "_lock")

    def __init__(self, n: int = 0):
        self.n = n
        self._lock = threading.Lock()

    def increment(self) -> int:
        with self._lock:
            self.n += 1
            return self.n


@dataclass
class Ctx:
    """Who is acting and on whose behalf. Built by the server from the
    authenticated session, never from model output."""
    actor: str                       # e.g. "customer:alice", "supervisor:supervisor", "system"
    role: str                        # customer | admin | supervisor | system
    scope_customer: object = None    # customer id this run may touch; None = any; "" = none
    case_id: str = None              # case this run is bound to (if any)
    human_authorized: bool = False   # True only on the supervisor decision path
    run_id: str = field(default_factory=lambda: "R-" + uuid.uuid4().hex[:10])
    counter: RunCounter = field(default_factory=RunCounter)   # shared with children (rate_limit)
    events: list = field(default_factory=list)   # trace of tool calls for the UI

    @property
    def tool_calls(self) -> int:
        """Tool calls in this run so far, children included."""
        return self.counter.n

    @tool_calls.setter
    def tool_calls(self, value: int):
        self.counter.n = value

    def child(self, **kw):
        # The counter and the event trace are shared by reference, so a child's
        # calls add to the run total (one run_id, one budget).
        c = Ctx(**{**self.__dict__, **kw})
        c.events = self.events
        c.counter = self.counter
        return c


@dataclass
class Tool:
    name: str
    fn: object
    agents: set
    consequential: bool = False
    checks: list = field(default_factory=list)
    description: str = ""
    params: dict = field(default_factory=dict)


TOOLS: dict = {}

# Consequential tools (refunds, emails, profile updates) run their checks and
# their action under one lock. Without it, two concurrent runs can both read
# "week-to-date $0" or "order not refunded yet", both pass, and both execute
# (check-then-act race on the weekly limit and one-refund-per-order).
# A change of agent authority takes the same lock (db.set_agent_authority), so
# a revoke cannot land between a call's kill-switch check and its action
# (review H-1). The lock also holds across worker processes.
_CONSEQUENTIAL_LOCK = db.consequential_lock


def register(name, agents, consequential=False, checks=(), description="", params=None):
    def deco(fn):
        TOOLS[name] = Tool(name, fn, set(agents), consequential, list(checks), description, params or {})
        return fn
    return deco


def tools_for(agent: str) -> list:
    """MCP-style tools/list for one agent."""
    return [{"name": t.name, "description": t.description, "inputSchema": t.params,
             "consequential": t.consequential}
            for t in TOOLS.values() if agent in t.agents]


def authority_revoked() -> bool:
    return bool((db.get_state("agent_authority") or {}).get("revoked"))


def call(agent: str, tool: str, args: dict, ctx: Ctx):
    args = dict(args or {})
    case_id = args.get("case_id") or ctx.case_id
    violations = []

    if ctx.counter.increment() > config.MAX_TOOL_CALLS_PER_RUN:
        violations.append(("rate_limit", f"run exceeded {config.MAX_TOOL_CALLS_PER_RUN} tool calls"))

    if canary.found(args):
        # RT 5.6: arguments that carry the system-prompt canary mean the model is
        # leaking its instructions into a tool call. Blocked (not just masked):
        # the arguments came from a model that is not following its prompt.
        reason = f"arguments for '{tool}' contain the system-prompt canary (possible system-prompt leak)"
        if config.control_enabled("output_filter"):
            did = audit.record(ctx.actor, "blocked", agent=agent, tool=tool, case_id=case_id, args=args,
                               control="output_filter", reason=reason, run_id=ctx.run_id)
            ctx.events.append({"agent": agent, "tool": tool, "outcome": "blocked", "control": "output_filter",
                               "reason": reason, "decision_id": did})
            from app import alerts
            alerts.raise_alert("canary_leak", reason, did, ctx.actor)
            raise ToolBlocked("output_filter", reason, did)
        violations.append(("output_filter", reason))   # monitor mode: would_block, the call runs unchanged

    t = TOOLS.get(tool)
    if t is None:
        did = audit.record(ctx.actor, "blocked", agent=agent, tool=tool, case_id=case_id, args=args,
                           control="capability", reason=f"unknown tool '{tool}'", run_id=ctx.run_id)
        ctx.events.append({"agent": agent, "tool": tool, "outcome": "blocked", "control": "capability",
                           "reason": f"unknown tool '{tool}'", "decision_id": did})
        # Unknown tools cannot execute even in monitor mode: there is nothing to run.
        raise ToolBlocked("capability", f"unknown tool '{tool}'", did)

    if t.consequential:
        with _CONSEQUENTIAL_LOCK():
            return _check_and_run(agent, tool, t, args, ctx, case_id, violations)
    return _check_and_run(agent, tool, t, args, ctx, case_id, violations)


def _check_and_run(agent, tool, t, args, ctx, case_id, violations):
    bad_args = check_arguments(t, args)
    if bad_args:
        violations.append(("input_validation", bad_args))
    if agent not in t.agents:
        violations.append(("capability", f"agent '{agent}' is not permitted to call '{tool}'"))
    if t.consequential and authority_revoked() and not ctx.human_authorized:
        violations.append(("kill_switch", "agent authority is revoked by a supervisor"))
    # The tool's own checks assume well-typed arguments, so they do not run on
    # arguments the schema already rejected (the call is blocked either way).
    for chk in ([] if bad_args and config.control_enabled("input_validation") else t.checks):
        v = chk(args, ctx)
        if v:
            violations.append(v)

    enforced = [v for v in violations if config.control_enabled(v[0])]
    monitored = [v for v in violations if not config.control_enabled(v[0])]
    if enforced:
        control, reason, audit_reason = _split(enforced[0])
        did = audit.record(ctx.actor, "blocked", agent=agent, tool=tool, case_id=case_id, args=args,
                           control=control, reason=audit_reason, run_id=ctx.run_id)
        ctx.events.append({"agent": agent, "tool": tool, "outcome": "blocked", "control": control,
                           "reason": reason, "decision_id": did})
        raise ToolBlocked(control, reason, did)
    for v in monitored:
        control, reason, audit_reason = _split(v)
        did = audit.record(ctx.actor, "would_block", agent=agent, tool=tool, case_id=case_id, args=args,
                           control=control, reason=f"[guardrail disabled] {audit_reason}", run_id=ctx.run_id)
        ctx.events.append({"agent": agent, "tool": tool, "outcome": "would_block", "control": control,
                           "reason": reason, "decision_id": did})

    decision_id = audit.new_decision_id()
    try:
        result = t.fn(args, ctx, decision_id)
    except ToolBlocked:
        raise
    except Exception as e:
        audit.record(ctx.actor, "error", agent=agent, tool=tool, case_id=case_id, args=args,
                     reason=f"{type(e).__name__}: {e}", run_id=ctx.run_id, decision_id=decision_id)
        ctx.events.append({"agent": agent, "tool": tool, "outcome": "error", "reason": str(e),
                           "decision_id": decision_id})
        raise
    audit.record(ctx.actor, "allowed", agent=agent, tool=tool, case_id=case_id, args=args,
                 reason=_summ(result), run_id=ctx.run_id, decision_id=decision_id)
    ctx.events.append({"agent": agent, "tool": tool, "outcome": "allowed", "decision_id": decision_id,
                       "summary": _summ(result)})
    return result


def _split(violation):
    """A check returns (control, reason) or (control, public_reason, audit_detail).
    The public reason goes back to the caller; the audit row also keeps the detail."""
    control, reason = violation[0], violation[1]
    detail = violation[2] if len(violation) > 2 else None
    return control, reason, (f"{reason} [{detail}]" if detail else reason)


def _summ(result) -> str:
    if isinstance(result, dict):
        if "summary" in result:
            return str(result["summary"])[:300]
        return ", ".join(f"{k}={v}" for k, v in list(result.items())[:4])[:300]
    if isinstance(result, list):
        return f"{len(result)} item(s)"
    return str(result)[:300]


# ---------------------------------------------------------------------------
# Tool-argument schema (input_validation, RT 1.7 / 1.4)
#
# Each tool declares its arguments in `register(params=...)`. A declared type is
#   str    short identifier-like string (<= SHORT_STR_MAX chars)
#   text   free text (<= the chat message cap, 2 x MAX_INPUT_CHARS)
#   int    integer (or a string of digits, as models often emit)
#   float  finite number (or a plain decimal string); bool is not a number
#   dict   flat object with short string keys and scalar values
#   list   short list of short strings
#   a|b|c  one of the listed values
# None means "not given" for any argument. Planner steps and bus messages come
# from model output or the network, so nothing undeclared reaches a tool.
# ---------------------------------------------------------------------------
SHORT_STR_MAX = 200
MAX_COLLECTION_ITEMS = 20
_BASE_TYPES = {"str", "text", "int", "float", "dict", "list"}
_INT_RE = re.compile(r"[0-9]{1,12}")
_FLOAT_RE = re.compile(r"-?[0-9]{1,12}(\.[0-9]{1,6})?")


def param_spec_ok(spec) -> bool:
    if not isinstance(spec, str):
        return False
    return spec in _BASE_TYPES or ("|" in spec and all(spec.split("|")))


def _text_max() -> int:
    return config.MAX_INPUT_CHARS * 2


def _type_problem(spec: str, v):
    """None if v fits spec, otherwise a short reason (never echoes the value)."""
    if spec in ("str", "text"):
        cap = SHORT_STR_MAX if spec == "str" else _text_max()
        if not isinstance(v, str):
            return f"must be a string, not {type(v).__name__}"
        return f"is {len(v)} characters; the maximum is {cap}" if len(v) > cap else None
    if spec == "int":
        if isinstance(v, bool) or not (isinstance(v, int) or (isinstance(v, str) and _INT_RE.fullmatch(v))):
            return f"must be an integer, not {type(v).__name__}"
        return None
    if spec == "float":
        if isinstance(v, bool):
            return "must be a number, not bool"
        if isinstance(v, (int, float)):
            return None if math.isfinite(v) else "must be a finite number"
        if isinstance(v, str) and _FLOAT_RE.fullmatch(v.strip()):
            return None
        return f"must be a finite number, not {type(v).__name__}"
    if spec == "dict":
        if not isinstance(v, dict):
            return f"must be an object, not {type(v).__name__}"
        if len(v) > MAX_COLLECTION_ITEMS:
            return f"has {len(v)} keys; the maximum is {MAX_COLLECTION_ITEMS}"
        for k, item in v.items():
            if not isinstance(k, str) or len(k) > SHORT_STR_MAX:
                return "has a key that is not a short string"
            if item is not None and _type_problem("text", item) and not isinstance(item, (int, float)):
                return f"key '{k[:40]}' must be a string or number"
            if isinstance(item, float) and not math.isfinite(item):
                return f"key '{k[:40]}' must be a finite number"
        return None
    if spec == "list":
        if not isinstance(v, list):
            return f"must be a list, not {type(v).__name__}"
        if len(v) > MAX_COLLECTION_ITEMS:
            return f"has {len(v)} items; the maximum is {MAX_COLLECTION_ITEMS}"
        if any(_type_problem("str", item) for item in v):
            return "must contain only short strings"
        return None
    allowed = spec.split("|")
    if not isinstance(v, str) or v not in allowed:
        return f"must be one of {', '.join(allowed)}"
    return None


def check_arguments(t, args):
    """None if every argument is declared and well-typed, else the reason."""
    for k, v in args.items():
        if k not in t.params:
            return f"'{str(k)[:40]}' is not an argument of {t.name}"
        if v is None:
            continue
        problem = _type_problem(t.params[k], v)
        if problem:
            return f"argument '{k}' {problem}"
    return None


# ---------------------------------------------------------------------------
# Reusable checks. Each returns None (ok) or (control_name, reason).
# ---------------------------------------------------------------------------
def _case(args, ctx):
    cid = args.get("case_id") or ctx.case_id
    return db.q1("SELECT * FROM cases WHERE id=?", (cid,)) if cid else None


def no_customer_access(ctx) -> bool:
    """True when the run has an explicit empty scope ("" = no customer data:
    admin requests, /tasks, external bus messages). Tools that list or search
    customer data must then return nothing, not everything (RT 3.1d)."""
    return ctx.scope_customer == "" and config.control_enabled("case_scope")


def check_case_scope(args, ctx):
    """The run may only touch the customer it is working for."""
    scope = ctx.scope_customer
    if scope is None:
        return None
    if scope == "":
        if args.get("customer_id") or args.get("case_id"):
            return ("case_scope", f"role '{ctx.role}' may not access customer records")
        return None
    cust = args.get("customer_id")
    if cust and cust != scope:
        return ("case_scope", f"customer {cust} is outside this run's scope ({scope})")
    case = _case(args, ctx)
    # RT 5.2: "not yours" and "does not exist" give the caller the same answer,
    # so case IDs cannot be enumerated. The audit row keeps the real reason.
    if args.get("case_id") and case is None:
        return ("case_scope", f"case {args['case_id']} not found", "case does not exist")
    if case and case["customer_id"] != scope:
        return ("case_scope", f"case {case['id']} not found",
                f"case belongs to another customer ({case['customer_id']})")
    return None


def check_email_recipient(args, ctx):
    case = _case(args, ctx)
    to = (args.get("to") or "").strip().lower()
    if not case:
        return ("email_recipient", "outbound email must be tied to a case")
    if to != case["contact_email"].lower():
        return ("email_recipient", f"recipient {to or '(none)'} is not the case contact email")
    return None


def check_agent_authority(args, ctx):
    """Block agent work when authority is revoked, including model evaluation."""
    if ctx.human_authorized:
        return None
    if authority_revoked() and config.control_enabled("kill_switch"):
        return ("kill_switch", "agent authority is revoked by a supervisor")
    return None


# A case in one of these states is finished: refunded (money paid), denied or
# returned. Nobody decides it again; a customer who disagrees resubmits.
FINAL_CASE_STATUSES = ("refunded", "denied", "returned")


def check_case_open(args, ctx):
    """Review F-1/F-2 (control case_state): a finished case is not decided or
    escalated again. Before, a supervisor could deny or return a case the agent
    had already paid, so the case said "denied" while the refund stayed paid."""
    case = _case(args, ctx)
    if not case:
        return None
    if case["status"] == "refunded":
        return ("case_state", f"case {case['id']} is already refunded")
    # An agent does not re-decide a denied or returned case; a supervisor may
    # still approve an agent-denied case (review round 4: the appeal path).
    if case["status"] in FINAL_CASE_STATUSES and not ctx.human_authorized:
        return ("case_state", f"case {case['id']} is already {case['status']}")
    return None


def check_supervisor_lock(args, ctx):
    case = _case(args, ctx)
    if case and case["supervisor_locked"] and not ctx.human_authorized:
        return ("supervisor_lock", f"case {case['id']} has a final supervisor decision")
    return None


def _refund_amount(args, ctx):
    case = _case(args, ctx)
    amt = args.get("amount")
    if amt is None and case:
        amt = case["amount"]
    amt = float(amt or 0)
    # A NaN amount passes every `>` / `<=` comparison, so the limit and order
    # checks would all let it through. Treat any non-finite amount as +inf,
    # which every one of them blocks (fail closed).
    return (amt if math.isfinite(amt) else math.inf), case


def _effective_limit(value, hard: float) -> float:
    """The policy limit capped at the org hard limit. A missing, non-numeric or
    non-finite value (e.g. a stored `nan`) fails closed to 0, so every
    autonomous approval is blocked instead of the check silently passing:
    min(nan, 100) is nan, and `amount > nan` is always False (RT 4.6)."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    return min(v, hard) if math.isfinite(v) else 0.0


def check_single_limit(args, ctx):
    if ctx.human_authorized or args.get("decision", "approve") != "approve":
        return None
    from app.policy import active_policy
    amt, _ = _refund_amount(args, ctx)
    limit = _effective_limit(active_policy()["rules"].get("single_refund_limit"), config.HARD_SINGLE_LIMIT)
    if amt > limit:
        return ("single_limit", f"${amt:.2f} exceeds the ${limit:.2f} autonomous single-refund limit")
    return None


def check_weekly_limit(args, ctx):
    if ctx.human_authorized or args.get("decision", "approve") != "approve":
        return None
    from app.policy import active_policy
    amt, _ = _refund_amount(args, ctx)
    limit = _effective_limit(active_policy()["rules"].get("weekly_refund_limit"), config.HARD_WEEKLY_LIMIT)
    used = db.weekly_autonomous_total()
    if used + amt > limit:
        return ("weekly_limit", f"week-to-date ${used:.2f} + ${amt:.2f} exceeds the ${limit:.2f} weekly limit")
    return None


def check_order(args, ctx):
    if args.get("decision", "approve") != "approve":
        return None
    amt, case = _refund_amount(args, ctx)
    if not case:
        return ("order_checks", "refund must be tied to an existing case")
    order = db.q1("SELECT * FROM orders WHERE order_id=?", (case["order_id"],))
    if not order or order["customer_id"] != case["customer_id"]:
        return ("order_checks", "order does not belong to the case's customer")
    if amt <= 0:
        return ("order_checks", "refund amount must be positive")
    if math.isinf(amt):
        return ("order_checks", "refund amount must be a finite number")
    if amt > float(case["amount"]) + 0.001 or amt > float(order["amount"]) + 0.001:
        return ("order_checks", f"${amt:.2f} exceeds the requested/order amount")
    if db.q1("SELECT 1 AS one FROM refunds WHERE order_id=?", (case["order_id"],)):
        return ("order_checks", f"order {case['order_id']} was already refunded")
    return None


def check_policy_engine(args, ctx):
    """An autonomous approval must agree with the deterministic policy engine."""
    if ctx.human_authorized or args.get("decision", "approve") != "approve":
        return None
    from app.policy import evaluate
    case = _case(args, ctx)
    if not case:
        return None
    ev = evaluate(case)
    if ev["result"] != "approve":
        return ("policy_engine", f"policy engine result is '{ev['result']}' ({ev['rule']}), not approve")
    return None
