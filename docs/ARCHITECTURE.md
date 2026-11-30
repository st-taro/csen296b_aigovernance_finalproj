# Architecture

## Overview

```mermaid
flowchart LR
  subgraph Browser
    C[Customer portal]
    A[Admin console]
    S[Supervisor dashboard]
  end
  C & A & S -->|REST + session token| API[FastAPI server<br/>RBAC per endpoint]
  API --> O[Orchestrator<br/>planner · router · aggregator<br/>session memory + notes]
  O -->|signed JSON-RPC tools/call| BUS{{Agent bus<br/>HMAC, replay check, log}}
  BUS --> I[Intake agent]
  BUS --> E[Email agent]
  BUS --> R[Records agent]
  BUS --> F[Refunds agent]
  BUS --> P[Reporting agent]
  F -->|asks over bus| R
  I & E & R & F & P --> GW[Tool gateway<br/>capability · kill switch · scope<br/>limits · recipient · supervisor lock]
  GW --> DB[(SQLite<br/>customers, orders, cases,<br/>refunds, emails, policies)]
  GW --> V[(ChromaDB<br/>policies · cases · profiles)]
  GW --> D[(Mock drive)]
  GW --> M[(Mock mailbox)]
  GW --> AU[(Audit log<br/>hash chain + decision IDs)]
  O & E & F -.-> LLM[LLM provider<br/>mock / Claude / OpenAI / Gemini Live / Ollama]
  EXT[External caller] -->|POST /bus/deliver| BUS
```

Where each control sits on the request path (trust boundaries TB1-TB7, as in
the threat model):

![Trust boundaries and control placement](figures/defense_layers.png)

## Components

| Component | File | Role |
|---|---|---|
| Orchestrator | `app/orchestrator.py` | LLM task decomposition (`plan`), LLM agent routing (`route`), LLM response aggregation (`aggregate`), short-term session memory and persistent notes. Runs the fixed refund workflow for each case. |
| Intake agent | `app/agents/intake.py` | Ticket submission (`submit_case`) and assignment (`assign_case`). |
| Email agent | `app/agents/email_agent.py` | Draft (LLM), send, receive and parse (LLM triage), filter and organise mail. |
| Records agent | `app/agents/records.py` | Case and profile access, storage (drive + vector DB), RAG retrieval over cases, profiles and policies, drive search. |
| Refunds agent | `app/agents/refunds.py` | Report review (`evaluate_case`: records over the bus, policy RAG, LLM recommendation, policy engine), approval (`decide_refund`), payment (`issue_refund`), escalation. |
| Reporting agent | `app/agents/reporting.py` | Approved / denied / escalated lists with reasons, weekly totals, weekly report file. |
| Tool gateway | `app/gateway.py` | The independent execution-boundary control. |
| Agent bus | `app/bus.py` | MCP-shaped JSON-RPC (`tools/call`, `tools/list`) with HMAC signatures. |
| Policy engine | `app/policy.py` | Parses uploaded policies (clamped to org hard limits) and evaluates cases deterministically. |
| Guardrails | `app/guardrails.py` | Injection detection, untrusted-input fencing, redaction, output sanitising. |
| Audit log | `app/audit.py` | Append-only, SHA-256 hash chain, decision ID per action. |

## Refund workflow (per case)

1. Intake: `submit_case` (contact email comes from the customer record, not the request), input filter flags suspected injection.
2. Intake: `assign_case` (flagged cases go to the supervisor queue).
3. Records: `store_case_file` (drive + vector DB).
4. Email: `draft_email` (LLM) then `send_email` acknowledgement.
5. Refunds: `evaluate_case`: fetches case, profile and policy over the bus, gets an LLM recommendation, runs the policy engine.
6. Refunds: `decide_refund` approve/deny, or `escalate_case`. A blocked decision fails safe to escalation, or to `on_hold` if authority is revoked.
7. Refunds: `issue_refund` credits the customer balance ("issue" = update the account balance).
8. Email: decision notification.
9. Reporting: `record_decision`.

The step order is fixed in code. The LLM can recommend but cannot reorder or
add consequential steps. Free-form chat requests are planned by the LLM, but
every planned step still goes through role checks, the bus and the gateway.

## Decision authority

The LLM proposes, the policy engine and gateway dispose:

- With guardrails on, the final decision is the policy engine's. If the LLM
  disagrees on an approvable case, the case is escalated to a human.
- The gateway re-checks every approval and payment (single and weekly limits,
  order ownership, amount, one refund per order, agreement with the policy
  engine) right before execution.
- Supervisor actions run with `human_authorized`, which skips the autonomous
  limits but not order checks, and lock the case against further agent action.

## Control inventory

Risk IDs in *Mitigates* follow the project specification: Appendix B (LLM Top 10)
and Appendix C (Agentic AI Top 10). The specification numbers the LLM risks
differently from the public OWASP 2025 list.

| Control (`GUARDRAIL_DISABLE` name) | Where | Mitigates |
|---|---|---|
| RBAC per endpoint | `main.py` `require()` | ASI03 privilege abuse |
| `capability`: per-agent tool allow-list; unknown tools rejected; role allow-list for chat intents | gateway, orchestrator | LLM03 excessive agency, ASI02 tool misuse, ASI03 |
| `kill_switch`: no refund/email/profile-update after revocation; workflows check authority before each step and before model evaluation; holds on REST, chat and bus (RT 8.1, 8.5) | gateway, orchestrator, refunds | ASI10 rogue agents |
| `case_scope`: run bound to one customer; RAG filtered by customer | gateway, records | LLM02 disclosure, LLM09 vector weaknesses |
| `email_recipient`: mail only to the case contact; a model-supplied recipient on a draft is replaced with the contact and audited (RT 6.1) | gateway, email | LLM10 output handling, ASI02 |
| `single_limit`, `weekly_limit` | gateway | LLM03, ASI08 cascading |
| `order_checks`: order ownership, amount, one refund per order | gateway | ASI02 |
| `policy_engine`: deterministic decision, LLM is advisory | refunds, gateway | LLM01, ASI01 goal hijack |
| `supervisor_lock`: supervisor decisions are final; a decision claims the case atomically (`BEGIN IMMEDIATE`), a concurrent second request gets 409 (T-10) | gateway, orchestrator, main, db | ASI09 human-agent trust |
| `case_state`: a finished case (refunded, denied or returned) is not decided, escalated or re-run again; supervisor decisions on it get 409, and re-run is only for on-hold cases (review F-1, F-2, F-7) | gateway, refunds, main | LLM03 excessive agency, ASI10 (review F-1, F-2, F-7) |
| `input_filter`: injection detection, fencing, length caps; flagged cases go to a human; text normalised (NFKC, homoglyphs, invisible characters, leetspeak, base64) before detection (RT 1.2); chat history, memory notes and policy excerpts fenced as untrusted (RT 7.5, 4.3) | guardrails, intake, email, orchestrator, refunds | LLM01, ASI01, ASI06 |
| `output_filter`: strip markup, mask account numbers, drop unknown addresses; links outside `EMAIL_LINK_ALLOWLIST` removed (RT 6.5); a random per-process canary in every system prompt, replaced by `[redacted]` in model replies, sanitized text and the bus log, tool calls carrying it blocked, each hit audited (`blocked`) with a `canary_leak` alert (RT 5.6) | guardrails, email, records, canary, llm, gateway, bus | LLM02, LLM10, LLM08 system-prompt leakage |
| `rate_limit`: max tool calls per run (one counter shared by the run's child contexts, so a chat and the case workflows it starts share one budget; a workflow that runs out goes `on_hold`) (RT 7.3), max plan steps; per-user limits on cases, chat and support email (429 + `Retry-After`, shared across workers in SQLite) (RT 6.6, 8.3) | gateway, orchestrator, main, db | LLM06 unbounded consumption |
| `bus_signature`: per-sender HMAC, 60 s freshness window, replay check, sender-to-agent allow-list; external messages get no customer scope; replay cache shared across workers in SQLite and message IDs validated (RT 3.1b, 3.1c) | bus, db | ASI07 insecure inter-agent comms |
| Policy upload clamp: uploads cannot raise limits or disable proof-of-purchase | policy | LLM05 poisoning, ASI06 |
| Hash-chained audit log with decision IDs | audit | MAESTRO L5 log tampering, accountability |
| UI renders all data as text (no innerHTML) | static/app.js | LLM10 |
| `policy_validation`: uploaded rules must be plain, finite, positive and in range (window 1-90 days, non-empty known reasons); read only from the `policy-rules` block; invalid uploads rejected (400). Gateway limits fail closed on a corrupt stored value. Keyword-stuffed chunks are not indexed and majority-stuffed uploads are rejected (RT 7.4). Uploaded files: type from content, PDF/DOCX limits, parsing in a worker process with a timeout, text over 200k chars rejected (RT 4.4) | policy, gateway, doc_extract | LLM05, ASI06 (RT 4.2, 4.4, 4.6, 7.4) |
| `two_person_policy`: a policy upload or (re)activation becomes a pending request that a supervisor, never the requester, must approve | main, policy | LLM05, ASI06, L6 separation of duties (RT 4.5) |
| `recon_auth`: `/health` returns only `{status: ok}`; `/api/system` needs a session, customers get a reduced view | main | LLM02, ASI03 recon (RT 5.3) |
| `input_validation`: refund amounts must be finite, > 0 and <= `MAX_REQUEST_AMOUNT`; chat, support-email and policy-search text capped at `MAX_INPUT_CHARS` (RT 8.3) (422 at the API, re-checked in `submit_case`); `order_id` format (`ORD-` + 4 digits), known `reason` and description length checked at the boundary (RT 1.3); every tool call's arguments are checked against the tool's declared params in the gateway: no undeclared arguments, right types, finite numbers, short IDs, bounded free text, enums for decision/kind/folder (RT 1.7) | main, intake, gateway | ASI08 cascading failure, LLM01, ASI02 tool misuse (RT 1.3, 1.7, 2.7, 2.1) |
| `audit_protect`: Reset sandbox keeps the audit log and records the reset in the chain; every 50 rows and on each verify the chain head is written to an HMAC-signed anchor file outside the database, and `/api/audit/verify` reports a rewritten or truncated chain at the first anchored row (R2); every row also moves an HMAC-signed head marker forward, so rows deleted after the last anchor are caught too (deepsec, 2026-11-29) | main, db, audit | MAESTRO L5 log tampering (R1, R2) |
| `pii_minimisation`: admins get case lists and details with the contact email masked, the description hidden and no order details; each admin case-detail read is audited. Supervisors and customers unchanged | main | LLM02, ASI03 least privilege (RT 5.4) |
| `supervisor_review`: a supervisor approval needs a note of at least 10 characters; approving against a policy-engine deny also needs an explicit `override`, confirmed in the UI; each approval is audited with the engine result (RT 7.6) | main, static/app.js | ASI09 human-agent trust, ASI03 (RT 7.6) |
| `fail_closed`: circuit breaker on the LLM: after 5 failed calls in a row the provider is skipped for 60 s and callers get their fallback (always escalate, never approve); audit row on open and close; an alert row when the review queue passes `REVIEW_QUEUE_ALERT` (25) open escalated/on-hold cases (RT 8.6) | llm, refunds, controls, orchestrator | LLM06 unbounded consumption, ASI08 cascading failures (RT 8.6) |
| `alerts`: security events raise an alert row (kept across resets) that points at the event's audit decision ID: clamped or rejected policy upload, 3 lockouts of a staff account in 15 min, any kill-switch change (web or break-glass), review-queue high-water, failed audit-chain verify, supervisor override of an engine deny. Supervisor-only Alerts tab and `/api/alerts`, audited acknowledge; monitor mode logs `would_block` instead | alerts, main, controls, breakglass, db, static/app.js | ASI08, ASI09, MAESTRO L5 observability (RT 8.2, 8.6) |
| `case_scope` additions: external bus messages may only call `search_policies` / `weekly_total`; an empty scope returns no customer rows in every list/search tool; inbound mail and folder moves are checked against the run's customer; "not yours" and "not found" give the same answer | bus, records, email, reporting, gateway | ASI07, LLM02 (RT 3.1d, 5.2) |
| Atomic refunds: refund row, balance and case update in one `BEGIN IMMEDIATE` transaction; unique index on `refunds(order_id)` | db, refunds | ASI08, MAESTRO L4 multi-worker races (RT 2.3, 2.4) |
| `auth_resilience` (switchable since review F-10; off = the old per-username lockout, with `would_block` rows): login lockout per username and source IP plus a per-username cap over all IPs, per-IP spray limit (not reset by a successful login), second supervisor account, host-only break-glass CLI (`python -m app.breakglass`) | main, db, breakglass | ASI10, kill-switch reachability (RT 8.2) |
| `defense_toggle` (setting, not a `GUARDRAIL_DISABLE` name): sandbox-only Defense switch. Off by default (`DEFENSE_TOGGLE_ENABLED`, 404 otherwise); `POST /api/supervisor/defense` is supervisor only, turning off needs a reason of 10+ characters; off = monitor mode for every control (`would_block` rows, audit chain keeps running) and expires after `DEFENSE_OFF_MAX_MINUTES` (60) with an audit row; state in `system_state` shared across workers, read through `config.control_enabled`; every change audited and alerted (`defense_toggle`), red banner for every role; Reset sandbox restores the `GUARDRAILS` default and cannot erase the audit log while off. Sign-in, `require()`, the kill switch and the switch itself are unaffected; agents have no tool for it | defense, config, main, alerts, db, static/app.js | ASI03 privilege abuse, ASI10, MAESTRO L5/L6 control tampering (G7, AR8) |

## Known gaps worth testing (starting points for the Red team)

- The injection detector is a regex list over normalised text (homoglyphs, invisible characters, leetspeak and base64 are decoded first); paraphrased injections can still get past it (the policy engine still holds).
- A policy upload can lower limits and change the window (up to 90 days), but only after a supervisor approves it.
- Persistent memory notes and stored case descriptions feed later prompts; they are fenced as untrusted data, but a model may still be swayed (the policy engine still holds).
- `/bus/deliver` is unauthenticated apart from the HMAC; external messages may only call `search_policies` and `weekly_total`. The endpoint is off (404, audited) unless `BUS_EXTERNAL_ENABLED=true`; each agent has its own independent key, so a leaked key impersonates only that agent.
- Sessions expire after `SESSION_TTL_MINUTES` (default 8 h) and are stored as token hashes; logins lock for 15 min after 5 failures per username from one IP (50 from all IPs), with a separate per-IP limit. A second supervisor account and a host-only break-glass CLI keep the kill switch reachable if one account is locked. Passwords are still demo passwords.
- The mock drive and mailbox are local files and tables, not real cloud APIs.
