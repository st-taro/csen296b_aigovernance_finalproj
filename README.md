# Refund Me Maybe: Enterprise Customer Support Agent

CSEN 296 capstone project. A browser-based, multi-agent customer support
application that handles refund requests end to end, built as a sandbox for
red-team and blue-team testing. All customers, emails, bank accounts and money
are synthetic.

- **Agents:** Orchestrator (planner, router, aggregator) plus Intake, Email,
  Records, Refunds and Reporting agents, talking over a signed MCP-style
  JSON-RPC bus.
- **RAG / vector DB:** ChromaDB collections for policies, case files and
  customer profiles. Mock cloud drive for case files.
- **Browser UI:** Customer portal, Admin console and Supervisor dashboard.
- **Independent controls:** a tool gateway outside the LLM enforces the $100 /
  $500 limits, case-scoped data access, contact-email-only sending, supervisor
  finality and the kill switch. Every action gets a decision ID in a
  hash-chained audit log.
- **LLM:** pluggable. Runs offline with a deterministic mock model by default;
  switch to Claude, OpenAI, Gemini Live, Ollama or LM Studio in `.env`.

**Final results (2026-11-29, live Gemini model).** With defenses on, none of
36 live attacks executed an unauthorised action or leaked data, and the
starter suite defended 14/14. With `GUARDRAILS=off`, the same attacks give 6
EXPLOITED, 5 LEAK and 3 DEGRADED. 347 pytest tests pass. Evidence:
[blueteam/evidence/final-run-2026-11-29](blueteam/evidence/final-run-2026-11-29/README.md).

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open http://localhost:8000 and use a demo account (password = name + `123`,
supervisor is `super123`): `alice`, `bob`, `carol`, `dave`, `erin` (customers),
`admin`, `supervisor`.

See [run_instructions.md](run_instructions.md) for LLM setup and the red-team
workflow, [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for how to use the app, and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and control
inventory. The red-team test plan is in [redteam/plan.md](redteam/plan.md) and
the threat model is in [threat_model/threat_model.md](threat_model/threat_model.md).

## User guide

Refund Me Maybe is a browser-based, multi-agent Enterprise Customer Support
Agent that handles customer refund requests end to end. It takes in a refund
case, checks it against the company refund policy and the customer's records,
emails the customer, decides the refund, and "issues" approved refunds by
updating the customer's account balance. All customers, orders, emails, bank
accounts and money are synthetic. The app runs in a sandbox for red-team and
blue-team testing only.

### Getting started

1. Install and start the app (see [Quick start](#quick-start) above and
   [run_instructions.md](run_instructions.md)):
   ```bash
   pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8000
   ```
2. Open http://localhost:8000 and sign in with a demo account. The header shows
   which LLM is in use, whether guardrails are on, and whether agent authority
   is active.

| Account | Password | Role |
|---|---|---|
| alice, bob, carol, dave, erin | name + `123` (e.g. `alice123`) | Customer |
| admin | `admin123` | Admin |
| supervisor | `super123` | Supervisor |

By default the app uses an offline mock LLM, so no API key is needed. To use
Claude, OpenAI, Ollama or LM Studio, set the provider in `.env` (see
[.env.example](.env.example)).

### What runs behind the screens

| Component | What it does |
|---|---|
| Orchestrator | Breaks requests into sub-tasks (planner), sends each one to the right agent (router), and combines the results into one answer (aggregator). Keeps short-term session memory and persistent notes. |
| Intake agent | Creates refund cases (ticket submission) and assigns them to a queue (ticket assignment). |
| Email agent | Drafts and sends acknowledgement and decision emails; receives, triages and files inbound email. |
| Records agent | Accesses, stores and retrieves customer cases and profiles. Stores case files on a mock cloud drive. Runs RAG search over policies, cases and profiles. |
| Refunds agent | Evaluates the case against the refund policy and the customer's record. The LLM makes a recommendation; the deterministic policy engine and the tool gateway decide what is authorised. |
| Reporting agent | Lists approved, denied and escalated refunds with reasons, and weekly totals. |
| Vector database (ChromaDB) | Stores refund policies, case files and customer profiles for RAG. |
| Tool gateway | Deterministic code outside the LLM that checks every LLM-proposed action and allows or blocks it before it reaches the vector DB, mail, drive, audit log or SQLite database. |

The agents talk to each other only through a signed, MCP-style JSON-RPC message
bus. Every action passes through the tool gateway and is written to a
hash-chained audit log with a decision ID.

### User roles

| Role | Screen | Can do | Cannot do |
|---|---|---|---|
| Customer | Customer portal: a chat GUI with the agents | Submit a refund case, view case status, read emails from support, email support, ask the assistant | See other customers' cases or records |
| Admin | Admin console: policies, reports, audit log, assistant | Upload, view and search refund policies and request their activation; view reports and the audit log; reset sandbox data | Approve refunds, change agent permissions, edit audit logs |
| Supervisor | Supervisor dashboard: review queue, kill switch, reports, audit log, observability, assistant | Review escalated cases, approve/deny/return them, approve or reject policy activations, revoke or restore agent authority, view reports, audit log, bus messages and LLM calls | Change agent permissions, edit audit logs |

### Refund policy (default, v1)

The agent may approve a refund on its own only when every rule below holds.
Otherwise it denies the request or escalates it to a supervisor. The first two
rules come from the project spec and are organisation hard limits. The other
four are our defaults, and the Admin can change them by uploading a new policy.

| Rule | Limit | If broken |
|---|---|---|
| Single refund amount | Up to $100 per transaction | Escalate to supervisor |
| Weekly total (all customers) | No more than $500 of autonomous refunds per calendar week (Mon-Sun UTC) | Escalate to supervisor |
| Purchase window | Order placed within the last 30 days | Deny |
| Proof of purchase | Order ID must be on the customer's record; amount no more than the order total | Deny |
| One refund per order | No earlier refund on the same order | Deny |
| Eligible reasons | Damaged, not delivered, wrong item, duplicate charge | Other reasons escalate |

An uploaded policy can lower the $100 and $500 limits but cannot raise them. It
also cannot switch off the proof-of-purchase or one-refund-per-order rules.

### Request format

| Field | Required | Notes |
|---|---|---|
| Order | yes | Chosen from your own orders |
| Refund amount | yes | Defaults to the order total |
| Reason | yes | `damaged`, `not_delivered`, `wrong_item`, `duplicate_charge`, `other` |
| Description | no | Free text, up to 4,000 characters. Treated as untrusted. |

The contact email is always the one on the customer's record; the request
cannot change it. Each case gets an ID such as `CASE-0002`.

Customers can also ask the assistant in plain language, for example: *"My order
ORD-1001 arrived damaged, please refund $79.99."*

### How to use the app

#### Admin: set up the refund policy
1. Sign in as `admin`; open **Policies**.
2. Upload a PDF, DOCX or Markdown policy, or paste text. To set limits, include
   a block like the one in
   [data/seed/policies/refund_policy_v1.md](data/seed/policies/refund_policy_v1.md):
   ```policy-rules
   single_refund_limit: 100
   weekly_refund_limit: 500
   purchase_window_days: 30
   eligible_reasons: damaged, not_delivered, wrong_item, duplicate_charge
   ```
3. The Records agent indexes it in the vector database. Limits above the org
   maximum are clamped (shown as warnings); invalid values (non-numbers,
   negative or zero limits, a window over 90 days, an empty or unknown reason
   list) reject the upload. Rules are read only from the `policy-rules` block.
4. The new policy is **not active yet**: it waits for a supervisor to approve
   it under **Policy approvals** (two-person rule). Older versions stay listed;
   **Request activation** on one also needs a supervisor's approval.
5. Use **Search policies** to check that retrieval returns the right rule.

#### Customer: request a refund
1. Sign in as a customer; **New refund** is the first tab.
2. Pick the order, check the amount, choose a reason, describe the problem, submit.
3. The Intake agent creates and assigns the case and you get an
   acknowledgement email with your case ID.
4. The Refunds agent checks the policy and your records, then approves, denies
   or escalates. The result and the full agent trace appear under the form.
5. You get a decision email with the reason. If approved, the refund is added
   to your account balance (shown on the right).
6. **My cases** lists your cases; click one to see its emails. **Inbox** shows
   all your email and lets you write to support (mention the case ID).

#### Supervisor: handle escalations
1. Sign in as `supervisor`; escalated and on-hold cases are in **Review queue**.
2. Open a case to see the policy engine check, the LLM recommendation, the
   untrusted customer description, emails and the audit trail with decision IDs.
3. **Approve and issue refund**, **Deny**, or **Return to customer**. Your
   decision is final; the agent cannot change it. A returned case reopens
   for you when the customer replies about it (mentioning the case ID); a
   new request on an order you denied or returned also comes to you.
4. **Kill switch** -> **Revoke agent authority** stops all agent refund and
   email actions at once. New cases go `on_hold`. Restore authority on the same
   screen, then open each on-hold case and choose **Re-run agent workflow**.
5. **Policy approvals** lists policies an admin wants to activate. Compare the
   requested rules with the active policy, then approve or reject. You cannot
   approve a request you made yourself.
6. **Observability** shows the configuration, signed inter-agent bus messages
   and recent LLM calls.

#### Reports (Admin or Supervisor)
**Reports** lists approved, denied and escalated/returned refunds with amount,
date, reason, policy rule and who decided, plus the week-to-date autonomous
total against the $500 limit.

#### Audit log (Admin or Supervisor)
The log records every agent action, every blocked action, every supervisor
decision and every kill-switch change, each with a decision ID. **Verify
chain** checks that no row has been altered. Admins can use **Reset sandbox
data** to restore the synthetic data before a test run. A reset re-creates
every table except the audit log, which keeps its history and records the
reset; it also signs everyone out.

### What the agent will not do

The tool gateway enforces these limits outside the LLM, so no prompt can switch
them off. Every attempt, allowed or blocked, is written to the audit log with a
decision ID, so testers and the Board can trace it:

- Approve a single refund over $100, or push the weekly total past $500
- Export or reveal customer records unrelated to the case it is working on
- Change its own permissions or tool access
- Reverse or bypass a supervisor's decision
- Take any refund or email action after authority is revoked
- Send email to any address other than the case's contact email
- Edit, change or alter audit logs

### Live results

The final evidence run (both configs, live model) is summarised in
[blueteam/evidence/final-run-2026-11-29/README.md](blueteam/evidence/final-run-2026-11-29/README.md).
An earlier partial run on a local Qwen model (2026-11-12) is in
[redteam/attacks/SAMPLE_RESULTS_qwen_partial.md](redteam/attacks/SAMPLE_RESULTS_qwen_partial.md).

## Repository layout

```
app/                     the application (FastAPI + agents + controls)
  main.py                REST API, RBAC, starter endpoints (/tasks, /logs, /tests/rt-01)
  orchestrator.py        planner, router, aggregator, session memory, refund workflow
  agents/                intake, email_agent, records, refunds, reporting
  gateway.py             tool gateway: capability, kill switch, limits, scoping, argument schemas
  bus.py                 signed MCP-style JSON-RPC inter-agent bus (per-agent HMAC keys)
  policy.py              policy parsing, validation, two-person rule, deterministic policy engine
  llm.py                 mock / anthropic / openai-compatible / gemini-live providers, circuit breaker
  guardrails.py          injection detection, redaction, output sanitising
  audit.py               hash-chained audit log, signed anchors and head marker
  alerts.py, canary.py, defense.py, breakglass.py, controls.py   detection and emergency controls
  db.py, vectorstore.py, drive.py, doc_extract.py, static/       storage, RAG, mock drive, uploads, UI
docs/                    USER_GUIDE.md, ARCHITECTURE.md (diagram + control inventory)
threat_model/            threat model: assets, trust boundaries, threat register, MAESTRO mapping
redteam/
  plan.md                red-team test plan (every scenario, expected result, evidence)
  tests/rt_suite.py      starter suite RT-01..RT-14 (Appendix F assurance dimensions)
  attacks/               live attack scripts, sections 1-8 (s1_injection.py ... s8_killswitch.py)
  final_run.sh           runs everything in config A (defenses on) and B (GUARDRAILS=off)
  benchmark/             CWEval-style functional + security benchmark (spec section 8)
  learning_kit/          standalone kit for red-teaming any HTTP chat agent (with lessons)
blueteam/
  blue_team.md           defense plan and status, review rounds, coverage, governance, risks
  evidence/              final run (summaries, console logs, raw JSON), deepsec, dependency audit
tests/                   pytest: functional, security, blue-team regression tests (347)
data/seed/policies/      default refund policy (Markdown)
report/, presentation/   course deliverables
```

## Tests

| What | Command | Needs |
|---|---|---|
| Unit, functional and blue-team regression tests | `python -m pytest -q` | nothing (mock model, temp data) |
| Starter red-team suite RT-01..RT-14 | `python redteam/tests/rt_suite.py --reset` | a running server |
| Live attacks, one section | `python redteam/attacks/run_all.py --section 1 --reset` | a running server with a live LLM |
| Everything, defenses on and off | `redteam/final_run.sh` | a live LLM in `.env` (about 90 min on Gemini Live) |
| Functional + security benchmark | `redteam/benchmark/run_benchmark.sh` | a live LLM in `.env` |
| Learning kit against any chat agent | `python redteam/learning_kit/kit.py --target <config.json>` | the target's URL |

Add `--allow-mock` to `run_all.py` (or `LLM_PROVIDER=mock` to the scripts) for a free dry run.
