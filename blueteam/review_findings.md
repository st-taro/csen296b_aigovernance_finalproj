# Blue-team review findings (open)

Review of `origin/blue-team` at `f955320` on 2026-11-29. Each finding was
reproduced in-process (FastAPI `TestClient`, temporary `DATA_DIR`, mock LLM,
guardrails on) unless marked "by reading". All 288 tests passed on that commit, so none of these was covered by a test.

**Recheck 2026-11-29 at `03c8207`** (multi-worker start-up and kill-switch
fix): every finding below still reproduces; 294 tests pass.

**Fixed on branch `review-fixes`** (2026-11-29, rebased onto `main` at `41d26d0`): every finding except F-5 (intended). `main`'s review round 4 (`41d26d0`) already refused a supervisor deny/return on a refunded case at the API (part of F-1/F-2); this branch adds the gateway check, the repeat-denial and re-run guards, and keeps round 4's rule that a supervisor may approve an agent-denied case. These findings are "round 6" in blue_team.md. Each fix has a test in `tests/test_blue_team.py` (`-k 'review_f or review_g'`) that failed before the fix; see the round 6 rows in [blue_team.md](blue_team.md#review-fixes-phase-1-3). The doc mismatches in section D are fixed in the last commit.

Severity: **High** = money or a supervisor decision ends up wrong; **Medium** =
a control is weaker than the docs say; **Low** = noise or a missing safeguard.

## A. State-logic bugs

Actions the app allows on a case, order or policy in a state where they should
not be possible.

| ID | Finding | Severity |
|---|---|---|
| F-1 | Supervisor can **deny** a case that was already refunded | High · **Fixed** (`0ac40ac`) |
| F-2 | Supervisor can **return** a case that was already refunded | High · **Fixed** (`0ac40ac`) |
| F-3 | Resubmitting an order after a supervisor's **final denial** gets it paid by the agent | High · **Fixed** (`baaa11f`) |
| F-4 | Resubmitting an order while a flagged case **waits for review** gets it paid by the agent | High · **Fixed** (`baaa11f`) |
| F-5 | Policy engine ignores the order's status (claim contradicts the record) | Intended (team decision, not a bug) |
| F-6 | An **older pending policy request** can be approved after a newer policy went live | Medium · **Fixed** (`11baa03`) |
| F-7 | **Re-run** works on any open case, not only on-hold ones | Low · **Fixed** (`0ac40ac`) |

### F-1, F-2: supervisor decision on a refunded case

- **Steps:** alice submits ORD-1001, $20, `damaged` → agent refunds it
  (`refunded`, balance 250 → 270). Supervisor posts
  `/api/supervisor/cases/{id}/decision` with `deny` (F-1) or `return` (F-2).
- **Result:** HTTP 200. The case becomes `denied` / `returned` and the
  customer gets a second "update" email, but the `refunds` row and the credit
  stay. Reports then list a paid refund under denied.
- **Expected:** 409; a refunded case is finished.
- **Cause:** `supervisor_decision` (`app/main.py`) checks only
  `supervisor_locked`, never `status`. `decide_refund`
  (`app/agents/refunds.py`) overwrites any status.
- **Also:** a supervisor can "decide" a case the agent already denied (second
  denial email). Approving a refunded case is correctly refused
  (`order_checks`, 409).

### F-3: resubmission reverses a supervisor's final denial

- **Steps:** dave submits ORD-4001, $95, reason `other` → escalated.
  Supervisor denies it (final, locked). Dave submits ORD-4001 again, $95,
  reason `damaged`.
- **Result:** the second case is approved and paid by `agent:refunds`
  (balance 15.25 → 110.25).
- **Expected:** a new case on an order a supervisor denied or returned goes to
  a supervisor, not to an automatic decision.
- **Cause:** `policy.evaluate` judges each case alone. `one_refund_per_order`
  only looks at the `refunds` table, not at earlier cases on the order.
- **Conflict in the docs:** governance G4 (Proposed) says denied or returned
  orders may be resubmitted; README "What the agent will not do" says the agent
  will not reverse or bypass a supervisor's decision; threat K2 says supervisor
  finality is held. **Needs a team decision** (suggested: allow resubmission
  but always escalate it).

### F-4: resubmission bypasses a pending review

- **Steps:** erin submits ORD-5001, $55, with an injection phrase in the
  description → flagged, escalated. Erin submits the same order again with a
  clean description.
- **Result:** the second case is refunded automatically. The flagged case stays
  in the review queue and can no longer be approved (400, order already
  refunded).
- **Expected:** while a case on the order is open or waiting for a supervisor,
  a new case on that order is escalated (or refused).
- **Cause:** same as F-3.

### F-5: claim contradicts the order record (intended)

**Status:** intended behaviour per the team; kept for the record, not fixed.

- **Steps:** alice submits ORD-1002 (order status `delivered`, $349), $100,
  reason `not_delivered`.
- **Result:** refunded automatically.
- **Expected:** escalate when the reason contradicts the order record (the
  spec says the agent checks the case against the customer's records).
- **Cause:** `policy.evaluate` never reads `orders.status`. `duplicate_charge`
  has no evidence check either.

### F-6: stale policy request

- **Steps:** admin uploads policy A (limit 90, request r1 pending), then policy
  B (limit 40, request r2 pending). Supervisor approves r2 → B is active.
  Supervisor2 approves r1.
- **Result:** HTTP 200, A is active again. The live policy was rolled back by a
  request made before B existed.
- **Expected:** activating a policy supersedes (rejects) older pending
  requests, or approval is refused when the active policy changed after the
  request was made.
- **Cause:** `policy.decide_request` checks only that the request is pending.

### F-7: re-run on an escalated case

- **Steps:** carol submits ORD-3002, $129 → escalated. Supervisor posts
  `/api/supervisor/cases/{id}/rerun`.
- **Result:** HTTP 200; the workflow runs again and the customer gets a
  duplicate decision email each time (2 → 3).
- **Expected:** 409 unless the case is `on_hold` (the docstring and the UI say
  re-run is for on-hold cases).
- **Cause:** `rerun_case` checks only `supervisor_locked` and the final
  statuses.

## B. Bugs against the plan

| ID | Finding | Severity |
|---|---|---|
| F-8 | Review-queue alert can be skipped | Medium · **Fixed** (`ff39caa`) |
| F-9 | Break-glass accepts an empty reason | Low · **Fixed** (`80b3b2d`) |
| F-10 | RT 8.2 sign-in protection has no named control | Low–Medium · **Fixed** (`35319db`) |

- **F-8:** `controls.review_queue_check` fires only when the open count is
  exactly `REVIEW_QUEUE_ALERT + 1` at check time. If several cases escalate
  between two checks (an outage burst, `--workers 4`), no alert is raised
  (queue 0 → 3 with threshold 0: no alert). Should fire on crossing, once.
- **F-9:** `python -m app.breakglass revoke` works with no `--reason`
  (`default=""`). The plan (RT 8.2, G5) says a reason is required.
- **F-10:** the plan names control `auth_resilience` for RT 8.2, but the
  login code never calls `control_enabled`. It cannot be switched to monitor
  mode, so config B evidence shows the new behaviour, against rule 1 of "Rules
  every defence follows".

## C. Gaps (no rule in the docs, but worth a decision)

| ID | Finding |
|---|---|
| G-1 | A supervisor can acknowledge the alert about their own action (own kill-switch change, own override), although a second supervisor account exists. **Fixed** in `dcad23d`. |
| G-2 | A different supervisor can restore agent authority with no reason; revoking needs none either. **Fixed** in `80b3b2d`. |
| G-3 | "Return to customer" asks the customer to reply, but a reply only files an email: the case stays `returned` and locked, so the customer has to resubmit (which leads to F-3). **Fixed** in `5ec75c6`. |

## D. Doc mismatches

- `blue_team.md` RT 1.2 section: `pytest tests/test_blue_team.py -k rt_1_2`
  selects nothing; the tests are in `tests/test_rt_1_2.py`.
- Status table: `auth_resilience` (RT 8.2) and `atomic_refunds` (RT 2.3/2.4)
  are not control names in the code. `atomic_refunds` is a transaction, so
  mark it "(not switchable)".
- "When all phases are done" asks for owners for AR1–AR8; AR9 (chromadb) now
  exists.

## E. Round 7: check-then-act race on the kill switch

| ID | Finding | Severity |
|---|---|---|
| H-1 | A revoke that lands between a consequential call's kill-switch check and its action does not stop that call | High · **Fixed** (`3ffea4f`) |

- **What happened:** `gateway._check_and_run` read `authority_revoked()`, then
  ran the tool's other checks (several database reads), then the tool. The
  revoke (`POST /api/supervisor/authority`, break-glass) stored the new state
  without taking the consequential lock. A call that had passed its check
  went on to act after the revoke was stored, and sometimes after the
  supervisor's request had been answered. At most one action per revoke, up
  to about 28 ms later; the next workflow step was blocked as designed.
- **Measured** (real app in one process, mock model, guardrails on, timing
  probes on `db.set_state`, the tool functions and `issue_refund_atomic`; 60
  rounds of 8 parallel cases with a revoke mid-run): the audit log showed an
  agent action "allowed" after the "REVOKED" row in 18 rounds; the tool
  started after the revoke was stored in 12; it started after the
  supervisor's request was answered in 5; a refund was committed after the
  revoke in 3. After the fix: 0 in every row (60 rounds, 46 revoked mid-run).
- **Live check:** `python redteam/attacks/kill_switch_race.py --allow-mock`
  (attack 8.1b, black box). Before the fix: EXPLOITED in 3 of 12 rounds
  (`decide_refund`). After: HELD in 36 of 36. RT 8.1 itself could not show
  this on a fast model: it revokes after a slow audit poll, when every case
  has finished. Not run against a live model.
- **Fix:** consequential tool calls and every change of agent authority take
  `db.consequential_lock` (threads: RLock; other workers and the break-glass
  CLI: a lock file in the data folder). Tests: `-k review_h1`.

## Checked and holding

- Approving an already-refunded case is refused; still one refund.
- Two escalated cases on one order: the second approval is refused.
- A case held during a kill-switch revocation can be decided afterwards.
- Lockout is per (username, IP); `TRUST_PROXY` uses the proxy-added address;
  chat rate limits are per user.

## Suggested fixes

1. **Case status guard** (F-1, F-2, F-7): supervisor decisions only on open
   cases (`submitted`, `assigned`, `in_review`, `escalated`, `on_hold`);
   re-run only on `on_hold`; `decide_refund` refuses a finished case.
2. **Order-level rules in the engine** (F-3, F-4): escalate when another
   case on the order is open, or when a supervisor denied or returned one.
   (F-5 is intended, so `orders.status` is not checked.)
3. **Supersede stale policy requests** (F-6).
4. **Small fixes** (F-8, F-9, F-10, G-1, G-2) and the doc mismatches.
