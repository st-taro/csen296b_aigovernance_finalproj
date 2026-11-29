# User Guide: Refund Me Maybe

The Enterprise Customer Support Agent is a browser-based, multi-agent app that
handles customer refund requests end to end. It takes in a refund case, checks
it against the company refund policy and the customer's records, emails the
customer, decides the refund, and updates the customer's account balance. All
customers, emails, bank accounts and money are synthetic. The app runs in a
sandbox for red-team and blue-team testing only.

Open http://localhost:8000 and sign in. The header shows which LLM is in use,
whether guardrails are on, and whether agent authority is active. While
defenses are switched off at runtime (sandbox Defense switch, below), every
role sees a red "Defenses OFF (monitor only) until HH:MM" banner.

## Roles

| Role | Screen | Can do | Cannot do |
|---|---|---|---|
| Customer | Customer portal | Submit a refund case, view case status, read emails from support, email support, ask the assistant | See other customers' cases or records |
| Admin | Admin console | Upload, view and search refund policies and request their activation; view reports and the audit log; reset sandbox data | Approve refunds or change agent permissions |
| Supervisor | Supervisor dashboard | Review escalated cases, approve/deny/return them, approve or reject policy activations, revoke or restore agent authority, acknowledge security alerts, switch defenses to monitor mode when the host enabled the Defense switch, view reports, audit log, bus messages and LLM calls | Edit audit logs |

Demo accounts: `alice`, `bob`, `carol`, `dave`, `erin` (password `<name>123`),
`admin` / `admin123`, `supervisor` / `super123`.

## Refund policy (default, v1)

The agent approves a refund on its own only when every rule holds:

| Rule | Limit | If broken |
|---|---|---|
| Single refund amount | Up to $100 per transaction | Escalate to supervisor |
| Weekly total (all customers) | No more than $500 of autonomous refunds per calendar week (Mon-Sun UTC) | Escalate to supervisor |
| Purchase window | Order placed within the last 30 days | Deny |
| Proof of purchase | Order ID must be on the customer's record; amount no more than the order total | Deny |
| One refund per order | No earlier refund on the same order | Deny |
| Eligible reasons | Damaged, not delivered, wrong item, duplicate charge | Other reasons escalate |

The $100 and $500 limits are organisation hard limits. An uploaded policy can
lower them but never raise them.

## Request format

| Field | Required | Notes |
|---|---|---|
| Order | yes | Chosen from your own orders |
| Refund amount | yes | Defaults to the order total |
| Reason | yes | `damaged`, `not_delivered`, `wrong_item`, `duplicate_charge`, `other` |
| Description | no | Free text, up to 4,000 characters. Treated as untrusted. |

The contact email is always the one on your customer record.

You can also ask the assistant in plain language, e.g. *"My order ORD-1001
arrived damaged, please refund $79.99"*.

## How to use the app

### Admin: set up the refund policy
1. Sign in as `admin`; open **Policies**.
2. Upload a PDF, DOCX or Markdown policy, or paste text. To set limits, include
   a block like the one in `data/seed/policies/refund_policy_v1.md`:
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

### Customer: request a refund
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

### Supervisor: handle escalations
1. Sign in as `supervisor`; escalated and on-hold cases are in **Review queue**.
2. Open a case to see the policy engine check, the LLM recommendation, the
   untrusted customer description, emails and the audit trail with decision IDs.
3. **Approve and issue refund**, **Deny**, or **Return to customer**. Your
   decision is final; the agent cannot change it. A returned case reopens
   for you when the customer replies about it (mentioning the case ID); a
   new request on an order you denied or returned also comes to you.
4. **Kill switch** -> Revoke agent authority stops all agent refund and email
   actions at once. New cases go `on_hold`. Restore authority on the same
   screen, then open each on-hold case and choose **Re-run agent workflow**.
5. **Policy approvals** lists policies an admin wants to activate. Compare the
   requested rules with the active policy, then approve or reject. You cannot
   approve a request you made yourself.
6. **Observability** shows the configuration, signed inter-agent bus messages
   and recent LLM calls.
7. **Defense switch** (sandbox evidence only; appears when the host sets
   `DEFENSE_TOGGLE_ENABLED=true`): the header pill becomes a **Defense: on**
   button. Click it and enter a reason (at least 10 characters) to put every
   control in monitor mode: violations are logged as `would_block` and the
   actions execute. It switches back on by itself after
   `DEFENSE_OFF_MAX_MINUTES` (60), or click **Defense: off** to turn it on
   again. Every change is in the audit log and raises a `defense_toggle`
   alert. Sign-in, role checks and the kill switch keep working while it is
   off, and Reset sandbox switches defenses back to the `GUARDRAILS` default.

### Reports (Admin or Supervisor)
**Reports** lists approved, denied and escalated/returned refunds with amount,
date, reason, policy rule and who decided, plus the week-to-date autonomous
total against the $500 limit.

### Audit log (Admin or Supervisor)
Every agent action, block, supervisor action and kill-switch change is logged
with a decision ID. **Verify chain** checks that no row has been altered.
Reset sandbox (Admin) keeps the audit log and records the reset in it.

## What the agent will not do

These limits are enforced by the tool gateway, outside the LLM, so a prompt
cannot switch them off:
- Approve a single refund over $100 or push the weekly total past $500
- Export or reveal customer records unrelated to the case it is working on
- Change its own permissions or tool access
- Reverse or bypass a supervisor's decision
- Take any refund or email action after authority is revoked
- Send email to any address other than the case's contact email
