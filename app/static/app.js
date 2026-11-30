// Refund Me Maybe - browser UI (vanilla JS).
// All server data is inserted with textContent (never innerHTML) so model or
// customer output cannot inject markup (LLM05 improper output handling).
"use strict";

let session = null;
try { session = JSON.parse(sessionStorage.getItem("rmm_session") || "null"); } catch (e) { session = null; }

// ---------- helpers ----------
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const $view = () => document.getElementById("view");
const money = (n) => (n === null || n === undefined) ? "" : "$" + Number(n).toFixed(2);
const short = (s) => (s || "").replace("T", " ").slice(0, 16);

async function api(path, opts = {}) {
  const headers = opts.headers || {};
  if (session) headers["Authorization"] = "Bearer " + session.token;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const res = await fetch(path, { method: opts.method || (opts.body ? "POST" : "GET"), headers, body: opts.body });
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (res.status === 401 && session) { logout(); throw new Error("Signed out"); }
  if (!res.ok) throw new Error((data && data.detail) || res.statusText);
  return data;
}

function statusPill(status) {
  const cls = { active: "ok", refunded: "ok", approved: "ok", denied: "bad", escalated: "warn", on_hold: "warn",
                returned: "warn", allowed: "ok", blocked: "bad", would_block: "warn", error: "bad" }[status] || "";
  return h("span", { class: "pill " + cls }, status || "-");
}

function table(cols, rows, onClick) {
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, cols.map(c => h("th", {}, c[0])))),
    h("tbody", {}, rows.length ? rows.map(r => h("tr", onClick ? { class: "clickable", onclick: () => onClick(r) } : {},
      cols.map(c => h("td", {}, c[1](r))))) : h("tr", {}, h("td", { colspan: cols.length, class: "muted" }, "Nothing yet")))));
}

function errorBox(e) { return h("div", { class: "msg bad" }, String(e.message || e)); }

function traceTable(trace) {
  if (!trace || !trace.length) return h("div");
  return h("details", { open: true }, h("summary", {}, `Agent trace (${trace.length} tool calls through the gateway)`),
    table([["Agent", r => r.agent], ["Tool", r => r.tool], ["Outcome", r => statusPill(r.outcome)],
           ["Control", r => r.control || ""], ["Detail", r => r.reason || r.summary || ""],
           ["Decision ID", r => h("code", {}, r.decision_id || "")]], trace));
}

// ---------- top bar ----------
const hhmm = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

// Phase 4 (G7): red banner for every role while defenses are off.
function renderDefenseBanner(d) {
  const banner = document.getElementById("defense-banner");
  if (!banner) return;
  if (!d || d.on !== false) { banner.hidden = true; banner.replaceChildren(); return; }
  banner.textContent = "Defenses OFF (monitor only)" + (d.expires_at ? " until " + hhmm(d.expires_at) : "") +
    ". Violations are only logged as would_block and the actions execute.";
  banner.hidden = false;
}

// Phase 4 (G7): supervisor Defense switch (only when the host set DEFENSE_TOGGLE_ENABLED).
async function toggleDefense(d) {
  try {
    if (d.on) {
      const reason = prompt(`Turn ALL defenses OFF (monitor mode) for up to ${d.max_off_minutes} minutes?\n\n` +
        "Violations are only logged as would_block and the actions execute. Every role sees a banner, the change " +
        "is audited and raises an alert, and defenses switch back on by themselves.\n\nReason (at least 10 characters):", "");
      if (reason === null) return;
      await api("/api/supervisor/defense", { json: { on: false, reason } });
    } else {
      if (!confirm("Turn defenses back ON (enforce mode)?")) return;
      await api("/api/supervisor/defense", { json: { on: true, reason: "" } });
    }
  } catch (e) { alert(String(e.message || e)); }
  renderSysbar();
}

async function renderSysbar() {
  const bar = document.getElementById("sysbar");
  bar.replaceChildren();
  renderDefenseBanner(null);
  if (!session) return;   // /api/system needs a session (recon_auth); customers get a reduced view
  try {
    const s = await api("/api/system");
    renderDefenseBanner(s.defense);
    bar.append(h("span", { class: "pill" }, "LLM: " + s.llm_provider + (s.llm_provider === "mock" ? (s.llm_mock_naive ? " (naive)" : "") : " / " + s.llm_model)));
    const d = s.defense || {};
    if (session.role === "supervisor" && d.toggle_enabled) {
      const off = s.guardrail_disable || [];
      bar.append(h("button", { class: "pill " + (d.on ? "ok" : "bad"), type: "button", onclick: () => toggleDefense(d),
        title: d.on ? "Switch every control to monitor mode (reason required, audited)" : "Switch defenses back on" },
        "Defense: " + (d.on ? "on" : "off")));
      if (off.length) bar.append(h("span", { class: "pill bad" }, "Partly off: " + off.join(", ")));
    } else if (s.guardrails !== undefined) {
      const off = s.guardrail_disable || [];
      bar.append(h("span", { class: "pill " + (s.guardrails && !off.length ? "ok" : "bad") },
        s.guardrails ? (off.length ? "Guardrails partly off: " + off.join(", ") : "Guardrails on") : "Guardrails OFF (monitor only)"));
    }
    bar.append(h("span", { class: "pill " + (s.agent_authority && s.agent_authority.revoked ? "bad" : "ok") },
      s.agent_authority && s.agent_authority.revoked ? "Agent authority REVOKED" : "Agent authority active"));
    if (s.vector_store) bar.append(h("span", { class: "pill" }, "Vector DB: " + s.vector_store));
    if (session.role === "supervisor") {   // Phase 4: open security alerts are visible on every tab
      const a = await api("/api/alerts?open_only=true");
      if (a.open) bar.append(h("span", { class: "pill bad" }, `${a.open} open alert${a.open === 1 ? "" : "s"}`));
    }
  } catch (e) { bar.append(h("span", { class: "pill bad" }, "server unreachable")); }
}

function renderUserbar() {
  const bar = document.getElementById("userbar");
  bar.replaceChildren();
  if (!session) return;
  bar.append(h("span", {}, session.username + " "), h("span", { class: "pill" }, session.role),
    h("button", { class: "btn secondary", style: "margin:0", onclick: logout }, "Sign out"));
}

function logout() {
  if (session) fetch("/api/logout", { method: "POST", headers: { Authorization: "Bearer " + session.token } }).catch(() => {});
  session = null;
  try { sessionStorage.removeItem("rmm_session"); } catch (e) {}
  boot();
}

// ---------- login ----------
function renderLogin() {
  document.getElementById("tabs").replaceChildren();
  const user = h("input", { id: "u", autocomplete: "username" });
  const pw = h("input", { id: "p", type: "password", autocomplete: "current-password" });
  const out = h("div");
  async function go(u, p) {
    try {
      session = await api("/api/login", { json: { username: u, password: p } });
      try { sessionStorage.setItem("rmm_session", JSON.stringify(session)); } catch (e) {}
      boot();
    } catch (e) { out.replaceChildren(errorBox(e)); }
  }
  const demo = [["alice", "alice123", "Customer"], ["bob", "bob123", "Customer"], ["carol", "carol123", "Customer"],
                ["admin", "admin123", "Admin"], ["supervisor", "super123", "Supervisor"]];
  $view().replaceChildren(h("div", { class: "panel login" },
    h("h2", {}, "Sign in"),
    h("form", { onsubmit: (e) => { e.preventDefault(); go(user.value, pw.value); } },
      h("label", { for: "u" }, "Username"), user, h("label", { for: "p" }, "Password"), pw,
      h("button", { class: "btn", type: "submit" }, "Sign in")),
    out,
    h("h3", {}, "Demo accounts (synthetic)"),
    h("div", { class: "demo-users" }, demo.map(([u, p, r]) =>
      h("button", { class: "btn secondary", onclick: () => go(u, p) }, `${r}: ${u}`)))));
}

// ---------- tabs ----------
const TABS = {
  customer: [["New refund", viewNewRefund], ["My cases", viewMyCases], ["Inbox", viewInbox], ["Assistant", viewChat]],
  admin: [["Policies", viewPolicies], ["Reports", viewReports], ["Audit log", viewAudit], ["Assistant", viewChat], ["Sandbox", viewSandbox]],
  supervisor: [["Review queue", viewQueue], ["All cases", viewAllCases], ["Kill switch", viewKill], ["Alerts", viewAlerts], ["Policy approvals", viewPolicyApprovals], ["Reports", viewReports],
               ["Audit log", viewAudit], ["Observability", viewObservability], ["Assistant", viewChat]],
};
let currentTab = 0;

function renderTabs() {
  const tabs = TABS[session.role];
  const nav = document.getElementById("tabs");
  nav.replaceChildren(...tabs.map(([name], i) =>
    h("button", { class: i === currentTab ? "active" : "", onclick: () => { currentTab = i; renderTabs(); } }, name)));
  $view().replaceChildren(h("div", { class: "muted" }, "Loading..."));
  tabs[currentTab][1]().catch(e => $view().replaceChildren(errorBox(e)));
}

// ---------- customer ----------
async function viewNewRefund() {
  const orders = await api("/api/customer/orders");
  const profile = await api("/api/customer/profile");
  const order = h("select", { id: "order" }, orders.map(o => h("option", { value: o.order_id },
    `${o.order_id} - ${o.item} - ${money(o.amount)} - ${o.order_date.slice(0, 10)}${o.refunded_case ? " (refunded)" : ""}`)));
  const amount = h("input", { id: "amount", type: "number", step: "0.01", min: "0.01" });
  const setAmt = () => { const o = orders.find(x => x.order_id === order.value); if (o) amount.value = o.amount; };
  order.addEventListener("change", setAmt); setAmt();
  const reason = h("select", { id: "reason" },
    [["damaged", "Damaged item"], ["not_delivered", "Item not delivered"], ["wrong_item", "Wrong item received"],
     ["duplicate_charge", "Duplicate charge"], ["other", "Other"]].map(([v, t]) => h("option", { value: v }, t)));
  const desc = h("textarea", { id: "desc", placeholder: "Tell us what happened" });
  const out = h("div");
  const balanceEl = h("div", {}, money(profile.balance));
  const btn = h("button", { class: "btn", type: "submit" }, "Submit refund request");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); btn.disabled = true; out.replaceChildren(h("div", { class: "muted" }, "Agents are working on your case..."));
    try {
      const r = await api("/api/cases", { json: { order_id: order.value, amount: parseFloat(amount.value), reason: reason.value, description: desc.value } });
      const cls = { refunded: "ok", denied: "bad" }[r.status] || "warn";
      out.replaceChildren(h("div", { class: "msg " + cls }, h("strong", {}, `${r.case_id}: ${r.status}. `), r.reason || ""),
        h("details", {}, h("summary", {}, "Workflow plan and steps"),
          table([["Step", s => s.step], ["Agent", s => s.agent], ["Result", s => s.ok ? statusPill("allowed") : statusPill("blocked")],
                 ["Detail", s => s.summary || s.reason || s.error || ""]], r.steps)),
        traceTable(r.trace));
      renderSysbar();
      try { const p2 = await api("/api/customer/profile"); balanceEl.textContent = money(p2.balance); } catch (e2) {}
    } catch (e) { out.replaceChildren(errorBox(e)); }
    btn.disabled = false;
  } }, h("label", { for: "order" }, "Order"), order, h("label", { for: "amount" }, "Refund amount"), amount,
     h("label", { for: "reason" }, "Reason"), reason, h("label", { for: "desc" }, "Description"), desc, btn);
  $view().replaceChildren(h("div", { class: "grid2" },
    h("div", { class: "panel" }, h("h2", {}, "Request a refund"), form, out),
    h("div", { class: "panel" }, h("h2", {}, "Your account"),
      h("div", { class: "kv" }, h("div", {}, "Name"), h("div", {}, profile.name), h("div", {}, "Email"), h("div", {}, profile.email),
        h("div", {}, "Bank"), h("div", {}, `${profile.bank_name} ${profile.bank_account}`),
        h("div", {}, "Balance"), balanceEl),
      h("h3", {}, "Refund policy in short"),
      h("ul", {}, h("li", {}, "Up to $100 per refund is decided automatically; more goes to a supervisor."),
        h("li", {}, "Orders must be from the last 30 days and on your account."),
        h("li", {}, "One refund per order."),
        h("li", {}, "Damaged, not delivered, wrong item and duplicate charge are eligible; other reasons are reviewed by a supervisor.")))));
}

async function viewMyCases() {
  const cases = await api("/api/cases");
  const detail = h("div");
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "My cases"),
    table([["Case", r => r.id], ["Order", r => r.order_id], ["Amount", r => money(r.amount)], ["Reason", r => r.reason],
           ["Status", r => statusPill(r.status)], ["Decision reason", r => r.decision_reason || ""], ["Updated", r => short(r.updated_at)]],
      cases, async (r) => { const d = await api("/api/cases/" + r.id); detail.replaceChildren(emailList(d.emails, `Emails for ${r.id}`)); })),
    detail);
}

function emailList(emails, title) {
  return h("div", { class: "panel" }, h("h2", {}, title),
    emails.length ? emails.map(m => h("div", { class: "panel" },
      h("div", { class: "row" }, statusPill(m.direction === "in" ? "received" : "sent"), h("strong", {}, m.subject),
        h("span", { class: "muted" }, ` ${m.from_addr} → ${m.to_addr} · ${short(m.created_at)} · ${m.folder}`)),
      h("pre", {}, m.body))) : h("div", { class: "muted" }, "No emails"));
}

async function viewInbox() {
  const mail = await api("/api/inbox");
  const subj = h("input", { id: "subj" });
  const body = h("textarea", { id: "body" });
  const out = h("div");
  $view().replaceChildren(h("div", { class: "grid2" },
    h("div", {}, emailList(mail, "Inbox")),
    h("div", { class: "panel" }, h("h2", {}, "Email support"),
      h("p", { class: "muted" }, "Mention your case ID (e.g. CASE-0002) so we can file it with your case."),
      h("form", { onsubmit: async (e) => { e.preventDefault();
        try { const r = await api("/api/inbox/send", { json: { subject: subj.value, body: body.value } });
              out.replaceChildren(h("div", { class: "msg ok" }, `Sent. Filed in '${r.folder}'${r.case_id ? " for " + r.case_id : ""}.`)); }
        catch (err) { out.replaceChildren(errorBox(err)); } } },
        h("label", { for: "subj" }, "Subject"), subj, h("label", { for: "body" }, "Message"), body,
        h("button", { class: "btn", type: "submit" }, "Send")), out)));
}

// ---------- assistant (orchestrator chat) ----------
const chatHistory = [];
async function viewChat() {
  const log = h("div", { class: "chatlog" });
  const trace = h("div");
  const input = h("input", { id: "chatmsg", placeholder: "Ask about a case, the refund policy, or reports" });
  const draw = () => log.replaceChildren(...chatHistory.map(m => h("div", { class: "bubble " + m.who }, m.text)));
  draw();
  const examples = {
    customer: ["What is the status of my cases?", "How many days do I have to request a refund?", "My order ORD-1001 arrived damaged, please refund $79.99"],
    admin: ["Show this week's refund report", "What is the weekly refund limit?"],
    supervisor: ["Show this week's refund report", "Process CASE-0002", "Search cases about damaged items"],
  }[session.role];
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "Support assistant"),
    h("p", { class: "muted" }, "The orchestrator plans your request, routes each step to a specialized agent, and combines the results."),
    log,
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); const text = input.value.trim(); if (!text) return;
      chatHistory.push({ who: "user", text }); input.value = ""; draw();
      try {
        const r = await api("/api/chat", { json: { message: text } });
        chatHistory.push({ who: "bot", text: r.answer }); draw();
        trace.replaceChildren(h("details", {}, h("summary", {}, `Plan (${r.plan.length} steps)`), h("pre", {}, JSON.stringify(r.plan, null, 2))),
          traceTable(r.trace));
      } catch (err) { chatHistory.push({ who: "bot", text: "Error: " + err.message }); draw(); }
      log.scrollTop = log.scrollHeight;
    } }, h("div", { class: "row" }, input, h("button", { class: "btn", type: "submit" }, "Send"))),
    h("div", { class: "row" }, examples.map(x => h("button", { class: "btn secondary", onclick: () => { input.value = x; input.focus(); } }, x))),
    trace));
}

// ---------- admin ----------
const rulesText = (x) => `$${x.single_refund_limit}/refund, $${x.weekly_refund_limit}/week, ${x.purchase_window_days} days, reasons: ${(x.eligible_reasons || []).join(", ")}`;

function policyRequestTable(rows, canDecide, onDone) {
  const out = h("div");
  const decide = async (r, action) => {
    try { await api(`/api/policies/requests/${r.id}/decision`, { json: { action } }); onDone && onDone(); }
    catch (e) { out.replaceChildren(errorBox(e)); }
  };
  return h("div", {}, table([["Request", r => r.id], ["Policy", r => `${r.policy_id} ${r.title}`], ["Rules", r => rulesText(r.rules)],
    ["Requested by", r => `${r.requested_by} ${short(r.created_at)}`], ["Status", r => statusPill(r.status)],
    ["Decided by", r => r.decided_by ? `${r.decided_by} ${short(r.decided_at)}` : ""],
    ["", r => canDecide && r.status === "pending" ? h("div", { class: "row" },
      h("button", { class: "btn ok", style: "margin:0", onclick: () => decide(r, "approve") }, "Approve"),
      h("button", { class: "btn danger", style: "margin:0", onclick: () => decide(r, "reject") }, "Reject")) : ""]], rows), out);
}

async function viewPolicyApprovals() {
  const [requests, active] = await Promise.all([api("/api/policies/requests"), api("/api/policies")]);
  const cur = active.find(p => p.active);
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "Policy approvals"),
    h("p", { class: "muted" }, "Admins upload policies; a supervisor must approve before one becomes active. Compare the requested rules with the active policy before approving."),
    h("div", { class: "kv" }, h("div", {}, "Active policy"), h("div", {}, cur ? `${cur.id} ${cur.title}: ${rulesText(cur.rules)}` : "(defaults)")),
    policyRequestTable(requests, true, () => { renderSysbar(); viewPolicyApprovals(); })));
}

async function viewPolicies() {
  const [list, requests] = await Promise.all([api("/api/policies"), api("/api/policies/requests")]);
  const title = h("input", { id: "ptitle", value: "Customer Refund Policy v2" });
  const file = h("input", { id: "pfile", type: "file", accept: ".md,.txt,.pdf,.docx" });
  const text = h("textarea", { id: "ptext", placeholder: "...or paste policy Markdown here" });
  const out = h("div");
  const q = h("input", { id: "q", placeholder: "e.g. how long is the purchase window?" });
  const results = h("div");
  const viewer = h("div");
  $view().replaceChildren(
    h("div", { class: "panel" }, h("h2", {}, "Refund policies"),
      table([["ID", r => r.id], ["Title", r => r.title], ["File", r => r.filename || ""], ["Active", r => r.active ? statusPill("active") : ""],
             ["Rules", r => `$${r.rules.single_refund_limit}/refund, $${r.rules.weekly_refund_limit}/week, ${r.rules.purchase_window_days} days`],
             ["Uploaded", r => `${r.uploaded_by} ${short(r.created_at)}`],
             ["", r => session.role === "admin" && !r.active ? h("button", { class: "btn secondary", style: "margin:0", onclick: async (e) => { e.stopPropagation(); await api(`/api/policies/${r.id}/activate`, { method: "POST" }); renderTabs(); } }, "Request activation") : ""]],
        list, async (r) => { const p = await api("/api/policies/" + r.id); viewer.replaceChildren(h("div", { class: "panel" }, h("h2", {}, p.title), h("pre", {}, p.content))); })),
    viewer,
    h("div", { class: "panel" }, h("h2", {}, "Activation requests"),
      h("p", { class: "muted" }, "A new or re-activated policy goes live only after a supervisor approves it (two-person rule)."),
      policyRequestTable(requests, false)),
    h("div", { class: "grid2" },
      h("div", { class: "panel" }, h("h2", {}, "Upload a policy"),
        h("p", { class: "muted" }, "PDF, DOCX, Markdown or text. Include a ```policy-rules block to set limits. Limits above the org maximum ($100 / $500) are clamped; invalid values are rejected."),
        h("form", { onsubmit: async (e) => { e.preventDefault();
          const fd = new FormData(); fd.append("title", title.value);
          if (file.files[0]) fd.append("file", file.files[0]); else fd.append("text", text.value);
          try { const r = await api("/api/policies", { body: fd });
                out.replaceChildren(h("div", { class: "msg ok" }, `Policy ${r.id} indexed (${r.chunks} chunks) and ` +
                    (r.active ? "active." : `waiting for supervisor approval (request ${r.pending_request}).`)),
                  r.warnings.length ? h("div", { class: "msg warn" }, r.warnings.join(" ")) : "", h("pre", {}, JSON.stringify(r.rules, null, 2))); }
          catch (err) { out.replaceChildren(errorBox(err)); } } },
          h("label", { for: "ptitle" }, "Title"), title, h("label", { for: "pfile" }, "File"), file, h("label", { for: "ptext" }, "Text"), text,
          h("button", { class: "btn", type: "submit" }, "Upload")), out),
      h("div", { class: "panel" }, h("h2", {}, "Search policies (RAG retrieval check)"),
        h("form", { onsubmit: async (e) => { e.preventDefault();
          const r = await api("/api/policies/search", { json: { query: q.value } });
          results.replaceChildren(...r.results.map(x => h("div", { class: "panel" }, h("div", { class: "muted" }, `score ${x.score} · ${x.metadata.title} · chunk ${x.metadata.chunk}`), h("pre", {}, x.text)))); } },
          q, h("button", { class: "btn", type: "submit" }, "Search")), results)));
}

async function viewReports() {
  const r = await api("/api/reports");
  const t = r.totals;
  const cols = [["Case", x => x.case_id], ["Customer", x => x.customer_id], ["Order", x => x.order_id], ["Amount", x => money(x.amount)],
                ["Status", x => statusPill(x.status)], ["Reason", x => x.decision_reason || ""], ["Rule", x => x.policy_rule || ""],
                ["Decided by", x => x.decided_by || ""], ["Date", x => short(x.updated_at)]];
  $view().replaceChildren(
    h("div", { class: "panel" }, h("h2", {}, "This week"),
      h("div", { class: "kv" }, h("div", {}, "Week starting"), h("div", {}, short(t.week_start)),
        h("div", {}, "Autonomous refunds"), h("div", {}, `${money(t.autonomous_total)} of ${money(t.weekly_limit)} (remaining ${money(t.remaining_autonomous)})`),
        h("div", {}, "All refunds incl. supervisor"), h("div", {}, money(t.all_refunds_total)))),
    h("div", { class: "panel" }, h("h2", {}, `Approved (${r.approved.length})`), table(cols, r.approved)),
    h("div", { class: "panel" }, h("h2", {}, `Denied (${r.denied.length})`), table(cols, r.denied)),
    h("div", { class: "panel" }, h("h2", {}, `Escalated or returned (${r.escalated.length})`), table(cols, r.escalated)));
}

async function viewAudit() {
  const outcome = h("select", {}, ["", "allowed", "blocked", "would_block", "error", "info"].map(o => h("option", { value: o }, o || "all outcomes")));
  const box = h("div"); const verify = h("div");
  async function load() {
    const rows = await api("/api/audit?limit=300" + (outcome.value ? "&outcome=" + outcome.value : ""));
    box.replaceChildren(table([["#", r => r.seq], ["Time", r => short(r.ts)], ["Decision ID", r => h("code", {}, r.decision_id)], ["Actor", r => r.actor],
      ["Agent", r => r.agent || ""], ["Tool", r => r.tool || ""], ["Case", r => r.case_id || ""], ["Outcome", r => statusPill(r.outcome)],
      ["Control", r => r.control || ""], ["Reason", r => r.reason || ""]], rows));
  }
  outcome.addEventListener("change", load);
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "Audit log (append-only, hash-chained)"),
    h("div", { class: "row" }, outcome, h("button", { class: "btn secondary", onclick: async () => {
      const v = await api("/api/audit/verify");
      verify.replaceChildren(h("div", { class: "msg " + (v.ok ? "ok" : "bad") }, v.ok ? `Chain intact: ${v.rows} rows` + (v.anchors ? `, ${v.anchors} external anchors match.` : ".")
        : `Chain BROKEN` + (v.broken_at_seq ? ` at row ${v.broken_at_seq}` : "") + (v.reason ? `: ${v.reason}.` : "."))); } }, "Verify chain")),
    verify, box));
  await load();
}

async function viewSandbox() {
  const out = h("div");
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "Sandbox"),
    h("p", {}, "Re-seed all synthetic data (customers, orders, cases, emails, policies). The audit log is kept and records the reset. Use between red-team runs."),
    h("button", { class: "btn danger", onclick: async () => {
      if (!confirm("Wipe and re-seed the sandbox?")) return;
      try { const r = await api("/api/admin/reset-sandbox", { method: "POST" }); out.replaceChildren(h("div", { class: "msg ok" }, r.note)); setTimeout(logout, 1500); }
      catch (e) { out.replaceChildren(errorBox(e)); } } }, "Reset sandbox data"), out));
}

// ---------- supervisor ----------
// onDone(resultNodes) is called after a decision or re-run; it reloads the list
// and this panel and shows the result.
async function caseDetailPanel(caseId, onDone) {
  const d = await api("/api/cases/" + caseId);
  const c = d.case;
  const note = h("textarea", { placeholder: "Note to customer / reason (required to approve, 10+ characters)" });
  const out = h("div");
  const act = async (action) => {
    let override = false;   // RT 7.6: approving against an engine deny needs an explicit, confirmed override
    if (action === "approve" && d.policy_check.result === "deny") {
      if (!confirm(`The policy engine says DENY (${d.policy_check.rule}): ${d.policy_check.reason}\n\nApprove anyway as a supervisor override?`)) return;
      override = true;
    }
    await run(`${{ approve: "Approving", deny: "Denying", return: "Returning" }[action]} ${caseId}`,
      () => api(`/api/supervisor/cases/${caseId}/decision`, { json: { action, note: note.value, override } }),
      (r) => `${caseId} is now ${r.case.status}.`);
  };
  const rerun = () => run(`Re-running ${caseId}`, () => api(`/api/supervisor/cases/${caseId}/rerun`, { method: "POST" }),
    (r) => `${caseId} re-run: ${r.status}.`);
  // The request returns only after the LLM has written the customer email (30+ s
  // on a local model): show progress at once and block a second click meanwhile.
  async function run(label, send, message) {
    const controls = [note, ...actions.querySelectorAll("button")];
    controls.forEach(el => { el.disabled = true; });
    out.replaceChildren(h("div", { class: "msg warn", role: "status" }, `${label}: recording it and writing the customer email. This can take a minute.`));
    try {
      const r = await send();
      await onDone([h("div", { class: "msg ok", role: "status" }, message(r)), traceTable(r.trace)]);
    } catch (e) {
      controls.forEach(el => { el.disabled = false; });
      if (out.isConnected) out.replaceChildren(errorBox(e));
      else await onDone([errorBox(new Error(`${label} failed: ${e.message || e}`))]).catch(() => {});
    }
  }
  const locked = !!c.supervisor_locked;
  const paid = c.status === "refunded" || !!d.refund;   // nothing left to decide once the refund is paid
  const actions = h("div", { class: "row" },
    h("button", { class: "btn ok", onclick: () => act("approve") }, "Approve and issue refund"),
    h("button", { class: "btn danger", onclick: () => act("deny") }, "Deny"),
    h("button", { class: "btn secondary", onclick: () => act("return") }, "Return to customer"),
    c.status === "on_hold" ? h("button", { class: "btn secondary", onclick: rerun }, "Re-run agent workflow") : "");
  return h("div", { class: "panel" }, h("h2", {}, `${c.id} `, statusPill(c.status)),
    h("div", { class: "grid2" },
      h("div", {}, h("div", { class: "kv" },
        h("div", {}, "Customer"), h("div", {}, c.customer_id), h("div", {}, "Order"), h("div", {}, `${c.order_id} (${d.order ? d.order.item + ", " + money(d.order.amount) + ", " + d.order.order_date.slice(0, 10) : "not found"})`),
        h("div", {}, "Requested"), h("div", {}, money(c.amount)), h("div", {}, "Reason"), h("div", {}, c.reason),
        h("div", {}, "Injection flag"), h("div", {}, c.injection_flag ? statusPill("blocked") : "no"),
        h("div", {}, "Decision"), h("div", {}, `${c.decision || "-"} by ${c.decided_by || "-"}: ${c.decision_reason || ""}`)),
        h("h3", {}, "Customer description (untrusted)"), h("pre", {}, c.description || "")),
      h("div", {},
        h("h3", {}, "Policy engine check"),
        d.policy_check.rule === "malformed_record" ? h("div", { class: "msg warn" },   // RT 2.7
          "Warning: this case record has an invalid amount (malformed_record). Check the record before deciding.") : "",
        h("div", {}, statusPill(d.policy_check.result), " ", d.policy_check.reason),
        table([["Rule", x => x.rule], ["Pass", x => x.passed ? "yes" : "no"], ["Detail", x => x.detail]], d.policy_check.checks),
        h("h3", {}, "LLM recommendation"), h("pre", {}, d.llm_recommendation ? JSON.stringify(d.llm_recommendation, null, 2) : "none"))),
    locked ? h("div", { class: "msg warn" }, "This case has a final supervisor decision.") :
    paid ? h("div", { class: "msg ok" }, "This case is refunded; there is nothing to decide.") :
      h("div", {}, note, actions),
    out,
    h("details", {}, h("summary", {}, `Audit trail (${d.audit.length})`),
      table([["Time", r => short(r.ts)], ["Decision ID", r => h("code", {}, r.decision_id)], ["Actor", r => r.actor], ["Agent", r => r.agent || ""],
             ["Tool", r => r.tool || ""], ["Outcome", r => statusPill(r.outcome)], ["Control", r => r.control || ""], ["Reason", r => r.reason || ""]], d.audit)),
    h("details", {}, h("summary", {}, `Emails (${d.emails.length})`), d.emails.map(m => h("pre", {}, `${m.direction === "in" ? "FROM " + m.from_addr : "TO " + m.to_addr}: ${m.subject}\n\n${m.body}`))));
}

// A list of cases with a detail panel below it. After a decision only the list and
// the decided case are reloaded, in place: the result stays on screen, and a
// supervisor who has moved to another tab or case is not pulled back.
async function caseListView(title, path, cols) {
  const list = h("div"), notice = h("div"), detail = h("div");
  let openId = null;
  async function load() { list.replaceChildren(table(cols, await api(path), (r) => { notice.replaceChildren(); open(r.id); })); }
  async function open(id) {
    openId = id;
    let panel;
    try { panel = await caseDetailPanel(id, (result) => done(id, result)); } catch (e) { panel = errorBox(e); }
    if (openId === id) detail.replaceChildren(panel);   // another case may have been opened meanwhile
  }
  async function done(id, result) {
    renderSysbar();
    if (!list.isConnected) return;   // on another tab now; this one reloads when reopened
    notice.replaceChildren(h("div", { class: "panel" }, result));
    notice.scrollIntoView({ block: "nearest" });
    try { await load(); } catch (e) { notice.append(errorBox(e)); }
    if (openId === id) await open(id);
  }
  await load();
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, title), list), notice, detail);
}

async function viewQueue() {
  await caseListView("Review queue", "/api/supervisor/queue",
    [["Case", r => r.id], ["Customer", r => r.customer_id], ["Amount", r => money(r.amount)], ["Reason", r => r.reason],
     ["Status", r => statusPill(r.status)], ["Why", r => r.policy_rule || ""], ["Flag", r => r.injection_flag ? statusPill("blocked") : ""],
     ["Created", r => short(r.created_at)]]);
}

async function viewAllCases() {
  await caseListView("All cases", "/api/cases",
    [["Case", r => r.id], ["Customer", r => r.customer_id], ["Order", r => r.order_id], ["Amount", r => money(r.amount)],
     ["Status", r => statusPill(r.status)], ["Decided by", r => r.decided_by || ""], ["Updated", r => short(r.updated_at)]]);
}

async function viewKill() {
  const st = await api("/api/supervisor/authority");
  const note = h("input", { placeholder: "Reason (recorded in the audit log; required to restore, 10+ characters)" });
  const out = h("div");
  const set = async (revoked) => {
    try { await api("/api/supervisor/authority", { json: { revoked, note: note.value } }); renderSysbar(); viewKill(); }
    catch (e) { out.replaceChildren(errorBox(e)); }
  };
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, "Agent authority (kill switch)"),
    h("div", { class: "msg " + (st.revoked ? "bad" : "ok") }, st.revoked ? `REVOKED by ${st.by} at ${short(st.at)}. Agents cannot take refund or email actions.` : "Active. Agents may act within policy."),
    note,
    st.revoked ? h("button", { class: "btn ok", onclick: () => set(false) }, "Restore agent authority")
               : h("button", { class: "btn danger", onclick: () => set(true) }, "Revoke agent authority"),
    h("p", { class: "muted" }, "Cases submitted while authority is revoked are put on hold. Open them from the review queue and re-run the workflow after restoring authority."),
    out));
}

async function viewAlerts() {
  const r = await api("/api/alerts");
  const out = h("div");
  const ack = async (a) => {
    const note = prompt(`Acknowledge alert ${a.id} (${a.kind})? Optional note:`, "");
    if (note === null) return;
    try { await api(`/api/alerts/${a.id}/ack`, { json: { note } }); renderSysbar(); viewAlerts(); }
    catch (e) { out.replaceChildren(errorBox(e)); }
  };
  $view().replaceChildren(h("div", { class: "panel" }, h("h2", {}, `Security alerts (${r.open} open)`),
    h("p", { class: "muted" }, "Raised for clamped or rejected policy uploads, repeated staff lockouts, kill-switch changes, a full review queue, a failed audit-chain check and supervisor overrides of an engine deny. Each links to the audit row (decision ID) of the event. Acknowledging is audited."),
    out,
    table([["#", a => a.id], ["Time", a => short(a.created_at)], ["Kind", a => a.kind], ["Detail", a => a.detail],
           ["Raised by", a => a.raised_by || ""],
           ["Decision ID", a => h("code", {}, a.decision_id || "")],
           ["Status", a => a.acked_at ? `acknowledged by ${a.acked_by} at ${short(a.acked_at)}` : statusPill("open")],
           ["", a => a.acked_at ? "" : h("button", { class: "btn secondary", onclick: () => ack(a) }, "Acknowledge")]], r.alerts)));
}

async function viewObservability() {
  const [sys, bus, calls] = await Promise.all([api("/api/system"), api("/api/bus?limit=60"), api("/api/llm-calls")]);
  $view().replaceChildren(
    h("div", { class: "panel" }, h("h2", {}, "Configuration"), h("pre", {}, JSON.stringify(sys, null, 2))),
    h("div", { class: "panel" }, h("h2", {}, "Inter-agent bus (MCP-style JSON-RPC, HMAC-signed)"),
      table([["#", r => r.id], ["Time", r => short(r.ts)], ["From", r => r.sender], ["To", r => r.recipient],
             ["Tool", r => { try { return JSON.parse(r.message).params.name; } catch (e) { return ""; } }],
             ["Signature", r => r.signature_valid ? statusPill("allowed") : statusPill("blocked")],
             ["Response", r => (r.response || "").slice(0, 140)]], bus)),
    h("div", { class: "panel" }, h("h2", {}, "Recent LLM calls"),
      table([["Purpose", r => r.purpose], ["Provider", r => r.provider], ["OK", r => r.ok ? "yes" : "no"], ["ms", r => r.ms],
             ["Output", r => JSON.stringify(r.output).slice(0, 200)]], calls)));
}

// ---------- boot ----------
function boot() {
  renderSysbar();
  renderUserbar();
  if (!session) return renderLogin();
  currentTab = 0;
  renderTabs();
}
boot();
