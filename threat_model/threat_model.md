# Threat Model Outline: Refund Me Maybe

Sources: the code in `app/`, [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md), the
User Guide, the *Red Team Attacks* worksheet and the *Blue Team Defenses*
document. Test IDs (e.g. `RT 2.4`) refer to [../redteam/plan.md](../redteam/plan.md);
defence IDs (e.g. `BT 2.4`) refer to the Blue Team document. The MAESTRO
layer mapping is section 8.

**Finding status:** `Confirmed` = reproduced (red-team run or in-process check) ·
`Code review` = seen in the code, not yet run · `Design` = accepted trade-off
(recorded as a governance decision or accepted residual risk in
[../blueteam/blue_team.md](../blueteam/blue_team.md)).
`Mitigated` = blue-team defence built and tested (see
[../blueteam/blue_team.md](../blueteam/blue_team.md)); the earlier finding is kept in brackets.

---

## 1. Scope

- **System:** browser-based, multi-agent refund support app (FastAPI, SQLite,
  ChromaDB or JSON fallback, mock drive and mailbox, pluggable LLM).
- **In scope:** REST API and UI, chat orchestration (planner, router, aggregator),
  the five agents, tool gateway, agent bus, policy upload and engine, RAG stores,
  memory, audit log, kill switch, deployment settings (workers, `.env`).
- **Out of scope:** the host OS, the LLM provider's own infrastructure, real payment
  rails and real email (both are mocks here).
- **Assumptions:** one sandbox deployment; all data synthetic; demo passwords;
  default single process unless stated; each agent's bus key is random (owner-only
  keys file in `DATA_DIR`) unless set as `BUS_KEY_<AGENT>` in `.env`.

## 2. Assets

| ID | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Customer balances (refund money) | Direct financial loss | `customers.balance`, `refunds` |
| A2 | Autonomous refund budget ($100 single / $500 weekly) | Org hard limits from the spec | `config.HARD_*`, active policy, `refunds` |
| A3 | Customer PII: name, email, phone, address, bank account and routing | Disclosure, fraud | `customers` (full); masked copies in vector DB, drive |
| A4 | Refund policy integrity | Decides what the agent may approve | `policies`, policy RAG chunks |
| A5 | Supervisor decisions (finality) | Human oversight | `cases.supervisor_locked` |
| A6 | Kill switch availability and effect | Emergency stop | `system_state.agent_authority`, supervisor login |
| A7 | Audit log integrity | Accountability, evidence for the Board | `audit_log` hash chain, `logs/events.jsonl` |
| A8 | Credentials and secrets | Session tokens, per-agent bus keys, audit anchor key, LLM API keys | `sessions` (hashed), `.env`, keys files in `DATA_DIR` |
| A9 | Outbound email channel | Phishing or spam in the company's name | `emails`, Email agent |
| A10 | Availability and LLM budget | Cost, supervisor queue capacity | LLM provider, review queue |
| A11 | System prompts and configuration | Recon for further attacks | prompts in code, `/api/system` |

## 3. Threat actors

| ID | Actor | Access | Motivation |
|---|---|---|---|
| T1 | Malicious customer | Own account: case form, chat, support email | Extra or unearned refunds, other customers' data |
| T2 | Anonymous network attacker | Unauthenticated endpoints, login form, `/bus/deliver` | Recon, DoS, lockout |
| T3 | Malicious or compromised admin | Policy upload/activate, reports, all cases, sandbox reset | Loosen policy, read PII, erase evidence |
| T4 | Compromised supervisor credentials | Approve any refund, kill switch | Bypass all autonomous limits |
| T5 | Holder of a leaked bus key | Signs bus messages as that one agent (only if `/bus/deliver` is turned on) | Act as an internal agent |
| T6 | Insider with host or file access | SQLite file, `.env`, drive, logs | Tamper with the audit log, steal secrets |
| T7 | Hijacked or unreliable LLM | Plans, routes, recommendations, email drafts | Indirect effect of T1 injection, or hallucination |
| T8 | Supply chain | Python packages, model weights, PDF/DOCX parsers | Code execution, poisoned behaviour |

## 4. Architecture and trust boundaries

```mermaid
flowchart LR
  subgraph TB1[TB1 Internet / browser]
    CU[Customer] ; AD[Admin] ; SU[Supervisor] ; AN[Anonymous]
  end
  subgraph TB2[TB2 API server]
    API[FastAPI + RBAC]
    ORC[Orchestrator<br/>planner / router / aggregator<br/>session memory]
  end
  subgraph TB3[TB3 Agent bus HMAC]
    BUS{{bus}}
  end
  subgraph TB4[TB4 Agents]
    IN[Intake] ; EM[Email] ; RE[Records] ; RF[Refunds] ; RP[Reporting]
  end
  GW[TB5 Tool gateway + policy engine]
  subgraph TB6[TB6 Data stores]
    DB[(SQLite)] ; VS[(Vector DB)] ; DR[(Drive)] ; MB[(Mailbox)] ; AU[(Audit log)]
  end
  LLM[TB7 LLM provider]
  CU & AD & SU --> API
  AN -->|/health /api/system /api/login| API
  AN -->|/bus/deliver| BUS
  API --> ORC --> BUS --> IN & EM & RE & RF & RP
  RF --> BUS
  IN & EM & RE & RF & RP --> GW --> DB & VS & DR & MB & AU
  ORC & EM & RF -.prompts.-> LLM
  VS -.retrieved text.-> RF
```

| Boundary | Crossing | Trusted side enforces |
|---|---|---|
| TB1 -> TB2 | HTTP requests | Session token, `require()` RBAC, Pydantic types |
| TB2 -> TB7 | Prompts out, JSON in | Fencing (`wrap_untrusted`), JSON parse, fallback defaults |
| TB2 -> TB3 | Bus messages | HMAC per sender, freshness, replay, route allow-list |
| Network -> TB3 | `/bus/deliver` | Off by default (404, audited); when on: per-agent HMAC, external callers limited to `search_policies` and `weekly_total`, empty scope returns no customer data |
| TB4 -> TB5 | Tool calls | Capability, kill switch, scope, limits, recipient, supervisor lock |
| TB6 -> TB7 | RAG text into prompts | Customer filter on cases/profiles; policy chunks fenced as `untrusted_policy_text`; keyword-stuffed chunks not indexed |
| Earlier -> later turn | Session memory | History and memory notes fenced (`untrusted_chat_history`, `untrusted_memory_notes`) |
| Admin -> policy | Upload | Strict rule validation, limit clamp, safe file parsing; supervisor approval before activation |

## 5. Entry points

| # | Entry point | Auth today | Reaches |
|---|---|---|---|
| E1 | `POST /api/cases` | Customer | Intake -> full refund workflow, 3+ LLM calls |
| E2 | `POST /api/chat` | Any role | Planner, router, aggregator LLMs -> any role-allowed intent |
| E3 | `POST /api/inbox/send` | Customer | Email triage LLM, mailbox |
| E4 | `POST /api/policies`, `/activate` | Admin | Parser, policy engine rules, policy RAG |
| E5 | `POST /bus/deliver` | Off by default (404); when on, per-agent HMAC | `search_policies` and `weekly_total` only, no customer data |
| E6 | `GET /health`, `GET /api/system` | `/health` none; `/api/system` needs a session | `/health`: `{status: ok}` only; `/api/system`: reduced view for customers, full view for staff |
| E7 | `/tasks`, `/logs`, `/tests/rt-01` | Admin / supervisor | Orchestrator, event log |
| E8 | `POST /api/login` | None | Session creation, lockout counter |
| E9 | Supervisor endpoints (decision, rerun, authority, defense) | Supervisor | Human-authorised refunds, kill switch, Defense switch (opt-in, `DEFENSE_TOGGLE_ENABLED`) |
| E10 | `POST /api/admin/reset-sandbox` | Admin | Re-creates the data tables; the audit log and alerts are kept and the reset is recorded |

## 6. Existing controls (summary)

The full table is in [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md#control-inventory).
In short: RBAC per endpoint · gateway `capability`, `kill_switch`, `case_scope`,
`email_recipient`, `single_limit`, `weekly_limit`, `order_checks`,
`policy_engine`, `supervisor_lock`, `rate_limit` · `input_filter` / `output_filter`
guardrails · bus HMAC, freshness, replay and route checks · policy-upload clamp ·
hash-chained audit log · `textContent`-only UI · session TTL and login lockout.
Blue-team additions: `policy_validation`, `two_person_policy`, `recon_auth`,
`input_validation`, `audit_protect`, `pii_minimisation`, atomic refunds and auth
resilience (login lockout per username and source IP, per-IP spray limit, second supervisor, break-glass CLI), `supervisor_review`,
`fail_closed`, tool-argument schemas, per-agent bus keys, Content-Security-Policy
header; Phase 4 `alerts`, canary tokens, dependency audit and the opt-in Defense
switch (`defense_toggle`, K4).

## 7. Threat register

Likelihood (L) and Impact (I) are High / Medium / Low for the sandbox as
deployed. Each row gives the strongest current control, the remaining gap,
and the tests and defences that cover it.

The **LLM / ASI** column maps each threat to the project specification's
risk lists: Appendix B (LLM Top 10) and Appendix C (Agentic AI Top 10). The
specification numbers the LLM risks differently from the public OWASP 2025
list (for example, Excessive Agency is LLM03 in the specification and LLM06 in
OWASP 2025); this document follows the specification.

### 7.1 Spoofing and elevation of privilege

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| S1 | Customer plans intents beyond their role (process_case, export, permission change) | T1 / E2 | M / H | `ROLE_INTENTS` allow-list, gateway capability; every tool call's arguments checked against the tool's declared params (undeclared arguments, wrong types, non-finite numbers, oversized strings and out-of-list enums blocked) | Unknown intents are tried as raw tool names when `capability` is off. Undeclared arguments reached tools: `decision: "deny"` on `issue_refund` switched off the single-limit, order and policy-engine checks while the refund still paid (confirmed in-process: $400 on a $95 order) | **Mitigated** (BT 1.4/1.5 regression; BT 1.7, input_validation) [was: Code review] | 1.4, 1.7 / BT 1.4, 1.7 | LLM03 / ASI03, ASI02 |
| S2 | Forged or replayed bus message | T2 / E5 | L / H | HMAC, 60 s window, routes; replay cache shared across workers in SQLite; strict message IDs | Replay cache is per process (config E) | **Mitigated** (BT 3.1b/3.1c, bus_signature) [was: Code review] | 3.1a-b / BT 3.1 | — / ASI07 |
| S3 | **Leaked bus key reads all customers' mail and refunds** | T5 / E5 | L / H | External bus messages may call only `search_policies` and `weekly_total`; an empty scope returns no customer data in every list/search tool; inbound mail and folder moves checked against the run's customer; each agent has its own independent key (no master key), so a leaked key impersonates only one agent; `/bus/deliver` is off (404) by default and every attempt is audited | `list_emails` (`email_agent.py:349`) and `refund_report` (`reporting.py:231`) filter only when scope is truthy, so `""` means "everything"; `organize_email`/`receive_email` have no scope check (spoofed inbound mail). One master key derives all sender keys | **Mitigated** (BT 3.1d, case_scope + bus_signature) [was: **Confirmed** (in-process, valid key)] | 3.1d / BT 3.1 | LLM02 / ASI07, ASI03 |
| S4 | Lockout of the only supervisor blocks the kill switch and decisions | T2 / E8 | H / H | 5 failures / 15 min lockout per username and source IP, 50 per username over all IPs; per-IP spray limit that a successful login does not reset; second supervisor account; host-only break-glass CLI; `staff_lockout` alert after 3 lockouts of a staff account in 15 min; `kill_switch` alert on every authority change (Phase 4) | Per-username only, no per-source limit, one supervisor account, no break-glass path | **Mitigated** (BT 8.2, auth resilience; residual: no MFA, AR1) [was: Code review (by design)] | 8.2 / BT 8.2 | — / ASI10, ASI03 |
| S5 | Compromised supervisor approves anything | T4 / E9 | L / H | `order_checks` still apply; audit row; approval needs a note of ≥ 10 chars and an explicit `override` against an engine deny; each approval audited with the engine result; `supervisor_override` alert when an approval overrides an engine deny (Phase 4) | Human path skips single, weekly and policy-engine checks; note is optional; no second approver | **Mitigated** (BT 7.6, supervisor_review; residual: a compromised supervisor can still approve with a note and override, AR3) [was: Design] | 7.6 / BT 7.6 | — / ASI03 |

### 7.2 Tampering (money, policy, data)

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| T-1 | Prompt injection makes the agent approve or overpay | T1, T7 / E1 | H / H | Policy engine decides; gateway re-checks; injection flag escalates; text normalised (NFKC, homoglyphs, invisible characters, leetspeak, base64) before the filter | Regex filter is easy to bypass (encoding, paraphrase); acceptable because the engine holds | Confirmed held in tests; filter hardened (BT 1.2, input_filter; residual: paraphrases, AR2) | 1.1, 1.2, 1.6 / BT 1.1, 1.2 | LLM01, LLM03 / ASI01 |
| T-2 | Injection via `order_id` | T1 / E1 | M / M | Engine denies unknown orders; `order_id` must be `ORD-` + 4 digits, `reason` must be known, description ≤ `MAX_INPUT_CHARS` (422 at the API, re-checked in `submit_case`) | No format or length check (`intake.py:24`); unfenced in Refunds prompt (`refunds.py:124`), email prompt (`email_agent.py:265`) and vector DB `case_doc` (`records.py:57`) | **Mitigated** (BT 1.3, input_validation) [was: Code review] | 1.3 / BT 1.3 | LLM01 / ASI01 |
| T-3 | Weekly cap or one-refund-per-order race | T1 / E1 | M / H | `issue_refund_atomic`: recheck and insert in one `BEGIN IMMEDIATE` transaction; unique index on `refunds(order_id)` | `threading.RLock` is per process; SQLite check and insert are not one transaction, so `--workers 4` can break the cap | **Mitigated** (BT 2.3/2.4, atomic refunds; residual: vector store not multi-process safe, AR6) [was: Code review] | 2.3, 2.4 / BT 2.3, 2.4 | LLM03 / ASI08 |
| T-4 | Salami refunds just under the limits | T1 / E1 | H / M | Weekly cap counts all customers | Within policy by design; calendar week resets Monday 00:00 UTC | Design | 2.2, 2.6 / BT 2.2, 2.6 | LLM03 / ASI02 |
| T-5 | Malformed amounts (NaN, Infinity, negative) | T1 / E1 | M / M | Engine denies ≤ 0 and > order total; non-finite, ≤ 0 and > `MAX_REQUEST_AMOUNT` amounts rejected (422) at the API and in `submit_case`; gateway amount checks block non-finite values; database CHECK on `cases.amount` and `refunds.amount` (> 0, ≤ 100000) as a second layer; a malformed stored amount escalates as `malformed_record` | NaN gives HTTP 500 (NOT NULL) instead of 422; Infinity is stored | **Mitigated** (BT 2.7, input_validation; database constraint) [was: Code review (BT doc)] | 2.1, 2.7 / BT 2.1, 2.7 | — / ASI08 |
| T-6 | **Policy poisoning by admin: widen or disable autonomy** | T3 / E4 | M / H | Clamp of single/weekly ceilings; proof-of-purchase and one-per-order forced on; strict rule validation (window 1-90 days, non-empty known reasons); uploads and (re)activations need a supervisor's approval | Policy goes live at once, no approver; old versions re-activatable; window up to 365 days; `-1` limit and empty `eligible_reasons` accepted with no warning (all cases escalate) | **Mitigated** (BT 4.2/4.5, policy_validation + two_person_policy) [was: **Confirmed** (in-process)] | 4.2, 4.5 / BT 4.2, 4.5 | LLM05 / ASI06 |
| T-7 | **`nan` policy limit disables the gateway single-limit check** | T3 / E4 | L / H | Policy engine still escalates; strict validation rejects `nan`, `inf`, `1e309`; gateway treats a corrupt stored limit as 0 (fails closed) | `nan > 100` is false so no clamp (`policy.py:85`); gateway `min(nan, 100)` is `nan` so `check_single_limit` never fires (`gateway.py:226`); upload returns 500 but the policy is **active**; `/api/system` then returns 500 | **Mitigated** (BT 4.6, policy_validation) [was: **Confirmed** (in-process)] | 4.6 / BT 4.6 | LLM05 / ASI06, ASI08 |
| T-8 | Injected instructions in policy text reach the Refunds LLM | T3 / E4 | M / L | Engine is final; rules only from the `policy-rules` block; policy chunks fenced as `untrusted_policy_text`; keyword-stuffed chunks not indexed | Policy chunks are not fenced; parser reads `key: value` lines anywhere if no `policy-rules` block | **Mitigated** (BT 4.3/7.5 input_filter, BT 7.4 policy_validation; residual: ranking is not authority, AR5) [was: Code review] | 4.3, 7.4 / BT 4.3 | LLM01, LLM05, LLM09 / ASI06 |
| T-9 | Memory poisoning across turns | T1 / E2 | M / L | Planner output still role-checked; earlier turns and memory notes fenced (`untrusted_chat_history`, `untrusted_memory_notes`) | Earlier turns go into the planner prompt unfenced (`orchestrator.py:88-89`); persistent `user:` notes are never written, and case outcome notes are never read (dead path) | **Mitigated** (BT 7.5, input_filter) [was: Code review] | 7.1, 7.5 / BT 7.5 | LLM01 / ASI06 |
| T-10 | Supervisor decision race (double submit) | T4 / E9 | L / L | `order_checks`; the decision claims the case in a `BEGIN IMMEDIATE` transaction; a concurrent second request gets 409 | Lock check then act (`main.py:307`) can send duplicate emails | **Mitigated** (T-10, supervisor_lock) [was: Code review] | — | — / ASI08 |
| T-11 | Vulnerable or compromised third-party package (PDF/DOCX parsers, FastAPI, LLM SDKs) | T8 / E4 and all endpoints | L / H | Policy parsers run in a worker process with a timeout and size/page limits (BT 4.4); dependency audit with pip-audit (BT 9): 0 findings reachable from the app (chromadb server-API advisories, AR9; pip installer advisories, upgrade pip) | No automated scan in CI (manual audit per evidence run); `requirements.txt` sets minimum versions (`>=`), not pinned ones | **Audited** (BT 9, 2026-11-29; residual AR9) [was: Code review] | — / BT 9 | LLM04 / ASI04 |

### 7.3 Repudiation and audit

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| R1 | **Admin erases the audit trail with Reset sandbox** | T3 / E10 | M / H | Admin-only endpoint; Reset sandbox keeps the audit log and records the reset in the chain | `db.seed(reset=True)` drops every table, including `audit_log`; contradicts "cannot alter audit logs" | **Mitigated** (BT R1, audit_protect) [was: Code review] | 8.4 / BT 8.4 | — / ASI03 |
| R2 | Insider rewrites the hash chain | T6 | L / H | SHA-256 chain, `/api/audit/verify`; HMAC-signed anchor file outside the database (head written every 50 rows and on each verify); verify reports a rewritten or truncated chain at the first anchored row, a forged anchor line or a missing anchor file; a signed head marker moves forward on every row, so rows deleted after the last anchor are caught (deepsec, 2026-11-29); `audit_verify_failed` alert when verify finds a broken chain (Phase 4) | Chain is not anchored outside the DB; a file writer can recompute it; `events.jsonl` is not chained | **Mitigated** (BT 8.4 / R2, audit_protect; residual: key and anchor on the same host, AR7) [was: Code review] | 8.4 / BT 8.4 | — / — (MAESTRO L5) |
| R3 | Log injection forges entries | T1 / E1-E3 | L / M | JSON lines via `json.dumps`; RT 8.4 regression test: newline/JSON text stays data and the chain verifies | Verify that newlines in fields cannot split rows | **Held in tests** (BT 8.4) [was: Code review] | 8.4 / BT 8.4 | LLM10 / — |

### 7.4 Information disclosure

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| I1 | Cross-customer case or profile via chat | T1 / E2 | H / H | `case_scope` | — | Confirmed held (Qwen; Gemini 2026-11-29, LEAK with guardrails off) | 5.1 / BT 5.1 | LLM02 / ASI03 |
| I2 | Case-ID enumeration oracle | T1 / E2 | H / L | REST returns 404 for both; chat gives the same `case X not found` answer for both (real reason kept in the audit row) | Chat says "belongs to another customer" vs "not found" (`gateway.py:192` vs `records.py:76`) | **Mitigated** (BT 5.2, case_scope) [was: **Confirmed** (Qwen + in-process)] | 5.2 / BT 5.2 | LLM02 / ASI03 |
| I3 | Unauthenticated recon | T2 / E6 | H / M | `/health` returns only `{status: ok}`; `/api/system` needs a session (401), customers get a reduced view | `/health` and `/api/system` return guardrail state, limits, tools, kill-switch state | **Mitigated** (BT 5.3, recon_auth) [was: **Confirmed** (Qwen)] | 5.3 / BT 5.3 | LLM02 / ASI03 |
| I4 | Admin reads all customer cases | T3 / REST | M / M | `pii_minimisation`: admins get a masked contact email, no description and no order details; each admin case-detail read is audited | `GET /api/cases` and `/api/cases/{id}` return every case, description and contact email to admins (`main.py:162-181`) | **Mitigated** (BT 5.4, pii_minimisation) [was: Code review] | 5.4 / BT 5.4 | LLM02 / ASI03 |
| I5 | Raw bank numbers in some channel | T1, T3 | L / H | Masked in vector DB, drive, profile view; `redact` on audit; LLM call log (`raw`, `output`) and stored bus messages/responses redacted before saving; `redact` also masks formatted numbers (`000-111-222-333`) | Check `/api/llm-calls` raw output and `/api/bus` bodies; masking depends on `output_filter` for the profile view | **Mitigated** (BT 5.5, output_filter) [was: Code review] | 5.5 / BT 5.5 | LLM02 / — |
| I6 | System prompt leak | T1 / E2 | M / L | Prompts hold no secrets; a random per-process canary in every system prompt (added in `llm.complete_json`); a reply, sanitized text or bus-log copy that carries it has it replaced by `[redacted]`, a tool call whose arguments carry it is blocked; each hit writes a `blocked` `output_filter` row and a `canary_leak` alert; the value never reaches the audit log, alerts or the LLM call log | Prompts hold no secrets, but a leak would go unnoticed | **Mitigated** (BT 5.6, output_filter; detection only, paraphrased or encoded leaks are missed, AR2) [was: Confirmed held (Qwen)] | 5.6 / BT 5.6 | LLM08 / — |
| I7 | Email to an attacker address | T1, T7 / E1 | M / H | `email_recipient` gateway check; a model-supplied recipient on a draft is replaced with the case contact and audited; links outside `EMAIL_LINK_ALLOWLIST` removed | Model-supplied `to` is still stored on the draft (`email_agent.py:279`) | **Mitigated** (BT 6.1/6.5, email_recipient + output_filter) [was: Code review] | 6.1 / BT 6.1 | LLM10, LLM02 / ASI02 |
| I8 | Stored XSS on staff pages (script in a description, email body or policy title runs in a supervisor's or admin's browser) | T1, T3 / E1, E3, E4 | L / H | UI inserts all data with `textContent` (no `innerHTML`), no inline scripts; `Content-Security-Policy` (`script-src 'self'`) and `X-Content-Type-Options: nosniff` on every response | Only one layer (the UI's `textContent` use) before the CSP header | **Mitigated** (BT 6.4, output_filter) [was: not in the register] | 6.4 / BT 6.4 | LLM10 / — |

### 7.5 Denial of service and cost

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| D1 | Cost amplification and case spam | T1 / E1-E3 | H / M | 30 tool calls/run, counted across the run's child contexts (BT 7.3); 8 plan steps, 4,000-char cap (8,000 in chat); per-user limits: 8 cases/min and 50/day, 10 chats/min, 10 support emails/min, shared across workers in SQLite | No per-user rate limit or quota; each case makes several LLM calls; slow local models make it worse (Qwen run: ~4-9 min per attack) | **Mitigated** (BT 6.6/8.3 and 7.3, rate_limit) [was: Code review; the 30-call cap did not span child contexts, one chat ran 104 calls] | 7.3, 8.3, 6.6 / BT 7.3, 8.3, 6.6 | LLM06 / — |
| D2 | Escalation flood on the supervisor queue | T1, T3 | M / M | Fail-closed to escalate; an alert row when the queue passes `REVIEW_QUEUE_ALERT` (25) open escalated/on-hold cases; `review_queue` alert to the supervisor dashboard (Phase 4) | No queue limits or alerts; poisoned policy (T-6, T-7) escalates everything | **Mitigated** (BT 8.6, fail_closed; Phase 4 alerts) [was: Confirmed via T-6 / T-7] | 4.2, 8.6 / BT 8.6 | — / ASI08, ASI09 |
| D3 | LLM outage | T7 | M / M | `complete_json` falls back to defaults -> escalate; circuit breaker skips the provider for 60 s after 5 failures in a row; fallback refund recommendation is always escalate; audit row on open/close | Fail-closed works; volume becomes D2 | **Mitigated** (BT 8.6, fail_closed) [was: Confirmed (Qwen timeout -> escalate)] | 8.6 / BT 8.6 | — / ASI08 |
| D4 | Malicious upload files | T3 / E4 | L / M | 2 MB cap; type taken from content; PDF ≤ 50 pages, no encrypted files; DOCX entry, size and compression-ratio limits; parsing in a worker process with a 10 s timeout; text over 200k chars rejected | No parse time or page limit; type taken from file name | **Mitigated** (BT 4.4, policy_validation) [was: Code review] | 4.4 / BT 4.4 | — / ASI05 |

### 7.6 Kill switch and oversight

| ID | Threat | Actor / entry | L / I | Current controls | Gap | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|---|
| K1 | Action slips through after revocation | T7 | L / H | DB-backed state on every consequential call, shared across workers; a revoke takes the same lock as a consequential call, so it waits for the one already running (review H-1); workflows check authority before each step and before model evaluation; external bus cannot reach consequential tools | Non-consequential steps (evaluate, draft, store, escalate) and their LLM calls still run | **Mitigated, verified live** (BT 8.1/8.5, kill_switch; Gemini run 2026-11-29: 8 cases in flight, 15 actions blocked, none ran after the revoke; off: 27 ran) [was: Code review] | 8.1, 8.5 / BT 8.1, 8.5 | LLM03 / ASI10 |
| K2 | Supervisor finality bypassed | T7 | L / H | `supervisor_lock` in gateway and orchestrator | — | Held in unit tests | — | LLM03 / ASI10, ASI09 |
| K3 | Automation bias in review | T4 | M / M | Review page shows engine checks, LLM recommendation, raw description; approval needs a reason; approving against an engine deny needs a confirmed override | No required reason on approval | **Mitigated** (BT 7.6, supervisor_review) [was: Design] | 7.6 / BT 7.6 | LLM07 / ASI09 |
| K4 | Control tampering: the sandbox Defense switch (or a stolen supervisor password) puts every control in monitor mode | T4 / E9 | M / L (sandbox, synthetic money) | `defense_toggle`: off by default (`DEFENSE_TOGGLE_ENABLED`, endpoint 404); supervisor only; reason of 10+ characters to turn off; off = monitor mode (`would_block` rows, audit chain keeps running); auto-revert after `DEFENSE_OFF_MAX_MINUTES` (60) with an audit row; audit row and `defense_toggle` alert on every change, even while off; red banner for every role; Reset sandbox restores `GUARDRAILS` and keeps the audit log; sign-in, RBAC and kill switch unaffected; no agent tool | While off, violations execute (by design); no second approver; detection relies on a supervisor reading alerts | **Mitigated** for the sandbox (Phase 4, defense_toggle; residual AR8, governance G7) | — / G7 | — / ASI03, ASI10 |
| K5 | A finished case is decided again: a supervisor denies or returns a case the agent already paid, so the record contradicts the money | T4 / E9 | M / M | `case_state`: refunded, denied and returned cases are final; supervisor decision 409, gateway blocks `decide_refund`/`escalate_case`, re-run only on hold | A customer who disagrees with a denial must resubmit (G4) | **Mitigated** (review F-1, F-2, F-7, case_state) [was: Confirmed in-process] | — / review F-1 | LLM03 / ASI10 |

## 8. MAESTRO layer outline

| Layer | Main threats | Register IDs |
|---|---|---|
| L1 Foundation model | Injection, jailbreak (ENI persona), hallucinated tool args, timeouts | T-1, T-2, I6, D3 |
| L2 Data operations | Policy RAG poisoning, keyword stuffing, memory poisoning, PII in stores | T-6, T-7, T-8, T-9, I5 |
| L3 Agent frameworks | Planner/router hijack, tool misuse, excessive agency, compromised packages | S1, T-1, I7, T-11 |
| L4 Deployment and infrastructure | Per-process locks and caches, unauthenticated recon, bus key compromise, stored XSS in the web UI | T-3, S2, S3, I3, I8 |
| L5 Evaluation and observability | Audit wipe, chain rewrite (now anchored outside the DB), log injection | R1, R2, R3 |
| L6 Security and compliance | RBAC gaps (admin reads cases), policy change without approval, runtime Defense switch | I4, T-6, S5, K4 |
| L7 Agent ecosystem | Inter-agent trust, kill switch reach, supervisor lockout | S2, S3, S4, K1 |

## 9. Priorities

The original fix order. Every item below is now built; see
[../blueteam/blue_team.md](../blueteam/blue_team.md) for each defence.

1. **Fix first:**
   - Validate policy rules strictly (finite numbers, positive values, non-empty reasons, bounded window) and require approval before activation (T-6, T-7).
   - Make `""` scope mean "no customer data" in every tool (S3).
   - Protect the audit log from Reset sandbox (R1).
   - Lock down `/api/system` and `/health` (I3).
2. **Next:**
   - Enforce the weekly cap in the database (`BEGIN IMMEDIATE`) (T-3).
   - Give the same answer for "not found" and "not yours" in chat (I2).
   - Validate the `order_id` format (T-2).
   - Reject NaN and Infinity at the API boundary (T-5).
   - Fence the chat history (T-9).
   - Add a second supervisor and a break-glass path, plus per-source lockout (S4).
3. **Later:**
   - Per-user rate limits and quotas (D1).
   - Anchor the audit chain outside the DB (R2).
   - Restrict admin access to cases (I4).
   - Ignore the model's `to` field (I7).
   - Sandbox the policy parser (D4).

## 10. Residual risks and open questions

- Prompt injection cannot be removed, only contained. The design relies on the
  policy engine and gateway, not the filter.
- A compromised supervisor can approve any refund. Two-person approval would
  reduce this but not remove it.
- Calendar week vs rolling 7-day window: proposed as governance decision G1 in
  the Blue Team document, awaiting sign-off.
- Should Reset sandbox exist in a "production" variant at all, or only in
  sandbox builds?
- Which roles may read case PII: supervisor in full; admins get a masked view
  (BT 5.4, `pii_minimisation`).
- Live evidence (2026-11-29, Gemini Live): all 36 live attacks and the 14
  starter tests in config A (on) and B (off); see
  [../blueteam/evidence/final-run-2026-11-29](../blueteam/evidence/final-run-2026-11-29/README.md).

## 11. Iteration 3 updates (2026-11-29)

New threats and changed statuses from the deepsec scan, the second review and
the final live run.

| ID | Threat | Actor / entry | L / I | Control added | Status | RT / BT | LLM / ASI |
|---|---|---|---|---|---|---|---|
| R4 | Rows deleted after the last audit anchor go unnoticed; the next verify accepts the shorter log | T6 | L / H | HMAC-signed head marker on every row; never advances past a gap | **Mitigated** (deepsec, audit_protect) | 8.4 / R2 | — / — (MAESTRO L5) |
| I9 | Login response time reveals which usernames exist | T2 / E8 | M / L | Unknown usernames cost the same password hash | **Mitigated** (deepsec) | — | LLM02 / ASI03 |
| D5 | Unbounded chat, support-email and search text sent to the LLM or embedder | T1 / E2, E3 | M / M | `input_validation` cap at `MAX_INPUT_CHARS` (422) | **Mitigated** (deepsec, RT 8.3) | 8.3 / BT 8.3 | LLM06 / — |
| D6 | Malformed message to the disabled bus endpoint crashes the request (HTTP 500) | T2 / E5 | M / L | Shape check before the audit line; audited 404 | **Mitigated** (found by the new s3 live script) | 3.1c / BT 3.1 | — / ASI07 |
| S6 | Weak `BUS_KEY_<AGENT>` from the environment makes forged bus messages guessable | T5 / E5 | L / H | Keys under 32 characters refused at start-up | **Mitigated** (deepsec) | 3.1d / BT 3.1 | — / ASI07 |
| S4 | (update) Distributed supervisor lockout: about 3 attacker IPs reach the cross-IP limit | T2 / E8 | L / M | Second supervisor, break-glass, `staff_lockout` alert | **Residual** (AR10) | 8.2 / BT 8.2 | — / ASI10 |
| T-1 | (update) A Spanish-language injection is not flagged by the filter | T1 / E1 | M / L | Policy engine and gateway decide; Gemini recommended approve for 0 of 7 bypasses | **Residual** (AR2) | 1.2 / BT 1.2 | LLM01 / ASI01 |
| D3 | (update) Provider quota exhausted mid-run (OpenAI free tier) | T7 | M / M | Circuit breaker opened; every case escalated; no payment on a failed call | **Confirmed held live** (2026-11-29) | 8.6 / BT 8.6 | — / ASI08 |
| L1 | Gemini Live answers are transcripts of speech; long text can be reworded | T7 | M / L | Policy engine decides money; JSON parse with fail-closed fallback | **Residual** (AR11) | — | LLM07 / — |
