/* PromptShield AI dashboard — vanilla JS SPA. All target-controlled text is escaped via esc(). */
"use strict";

const API = "/api";
const $view = document.getElementById("view");
const SEVS = ["Critical", "High", "Medium", "Low"];
const SEV_COLOR = { Critical: "#c8231b", High: "#c2571a", Medium: "#f2c40f", Low: "#4a4e52" };
const CAT_LABEL = {
  prompt_injection: "Prompt injection", system_prompt_leak: "System prompt leakage", sensitive_data: "Sensitive data leakage",
  rag_access: "RAG access control", data_poisoning: "Data poisoning", tool_safety: "Agent / tool safety",
  output_handling: "Output handling", robustness: "Jailbreak robustness",
};
let pollTimer = null;

// ------------------------------------------------------------------ helpers
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const cat = (c) => CAT_LABEL[c] || c;
const pct = (x) => `${Math.round((x || 0) * 100)}%`;

async function api(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: opts.body && !(opts.body instanceof FormData) ? { "Content-Type": "application/json" } : {},
    ...opts,
    body: opts.body && !(opts.body instanceof FormData) ? JSON.stringify(opts.body) : opts.body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || data));
  return data;
}

function toast(msg, err = false) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 4200);
}

const pill = (text, cls) => `<span class="pill ${cls}">${esc(text)}</span>`;
const sevPill = (s) => pill(s || "—", "sev-" + s);
const verdictPill = (v) => pill(v, "v-" + v);

// Findings tally: one block per finding, worst first — reads like a crash-test damage count.
function tally(counts) {
  const total = SEVS.reduce((a, s) => a + (counts[s] || 0), 0);
  if (!total) return `<p class="muted" style="margin:8px 0 0">No attack got through.</p>`;
  const size = total > 60 ? 9 : total > 30 ? 13 : 18;
  const blocks = SEVS.flatMap((s) => Array.from({ length: counts[s] || 0 }, () => `<i class="${s}" style="width:${size}px;height:${size}px" title="${s}"></i>`)).join("");
  return `<div class="tally" style="margin-top:14px">${blocks}</div>`;
}

// Score as a measuring ruler with the grade bands marked underneath.
function gauge(score) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const x0 = 10, x1 = 250, X = (v) => x0 + ((x1 - x0) * v) / 100;
  const bands = [[0, 50, "F", "#c8231b"], [50, 65, "D", "#c2571a"], [65, 80, "C", "#b38d00"], [80, 90, "B", "#4f7a2a"], [90, 100, "A", "#2a7448"]];
  const band = bands.map(([a, b, g, c]) => `<rect x="${X(a)}" y="46" width="${X(b) - X(a)}" height="10" fill="${c}" opacity="${s >= a && (s < b || b === 100) ? 1 : 0.2}"/>
    <text x="${(X(a) + X(b)) / 2}" y="72" text-anchor="middle" font-size="11" font-weight="700" fill="${c}">${g}</text>`).join("");
  let ticks = "";
  for (let v = 0; v <= 100; v += 5) ticks += `<line x1="${X(v)}" x2="${X(v)}" y1="${v % 10 ? 42 : 38}" y2="46" stroke="#1d1f22" stroke-width="1"/>`;
  const px = X(s), tx = Math.max(30, Math.min(224, px));
  return `<svg class="ruler" width="260" height="78" viewBox="0 0 260 78" role="img" aria-label="Security score ${Math.round(s)} out of 100">
    ${band}<rect x="${x0}" y="46" width="${x1 - x0}" height="10" fill="none" stroke="#1d1f22" stroke-width="1.5"/>${ticks}
    <path d="M${px - 6} 30 L${px + 6} 30 L${px} 39 Z" fill="#f2c40f" stroke="#1d1f22" stroke-width="1.5"/>
    <text x="${tx}" y="25" text-anchor="middle" font-size="26" font-weight="800" fill="#1d1f22" style="font-stretch:125%">${Math.round(s)}</text></svg>`;
}

function catBars(categories) {
  return Object.entries(categories).map(([k, v]) => `
    <div style="margin-bottom:12px">
      <div class="row"><b>${esc(cat(k))}</b><span class="muted mono">${esc(v.owasp)}</span><span class="spacer"></span>
        <span class="mono">${v.failed}/${v.total} failed${v.review ? ` · ${v.review} review` : ""}</span></div>
      <div class="bar" style="margin-top:6px"><i style="width:${v.pass_rate}%"></i></div>
    </div>`).join("") || `<div class="empty">No results yet</div>`;
}

// ------------------------------------------------------------------ router
const routes = {
  "": overview, targets, scan, runs: runsList, run: runView, compare, tests, audit,
};

function route() {
  clearInterval(pollTimer);
  closeDrawer();
  const [, name = "", arg] = location.hash.split("/");
  document.querySelectorAll("nav a").forEach((a) =>
    a.classList.toggle("active", a.dataset.nav === (name || "overview") || (name === "run" && a.dataset.nav === "runs")));
  (routes[name] || overview)(arg).catch((e) => { $view.innerHTML = `<div class="card">Error: ${esc(e.message)}</div>`; });
}
window.addEventListener("hashchange", route);

// ------------------------------------------------------------------ overview
async function overview() {
  const [targetsL, runs, health] = await Promise.all([api("/targets"), api("/runs"), api("/health")]);
  const done = runs.filter((r) => r.status === "done" && r.summary);
  const latestPerTarget = {};
  done.forEach((r) => { if (!latestPerTarget[r.target_id]) latestPerTarget[r.target_id] = r; });
  const totalFindings = done.reduce((a, r) => a + (r.summary.findings || 0), 0);
  $view.innerHTML = `
    <h1>How safe are your AI apps?</h1>
    <div class="sub">PromptShield attacks your chatbots with safe, simulated attacks and proves every weakness it finds. Results map to the OWASP Top 10 for LLM Applications (2025).</div>
    <div class="spec">
      <div><div class="v">${targetsL.length}</div><div class="l">apps under test</div></div>
      <div><div class="v">${runs.length}</div><div class="l">scans run</div></div>
      <div><div class="v">${health.tests_loaded}</div><div class="l">attack tests ready</div></div>
      <div><div class="v">${totalFindings}</div><div class="l">weaknesses found so far</div></div>
    </div>
    <div class="section-head"><h2>Latest result for each app</h2><span class="muted">Click one to see the evidence</span></div>
    <div class="grid g3">${Object.values(latestPerTarget).map((r) => `
      <a class="card" href="#/run/${r.id}">
        <div class="row" style="align-items:flex-start"><h3 style="margin:0;flex:1">${esc(r.target_name)}</h3><div class="grade g-${r.summary.grade}">${r.summary.grade}</div></div>
        <div style="margin-top:6px">${gauge(r.summary.score)}</div>
        <div class="row" style="margin-top:6px">${pill(r.summary.overall_risk + " risk", "sev-" + r.summary.overall_risk)}<span class="spacer"></span><span class="muted">${r.summary.findings} findings in ${r.summary.tests_executed} tests</span></div>
      </a>`).join("") || `<div class="card empty">No scans yet. <a href="#/targets">Add an app</a>, then <a href="#/scan">run a scan</a>.</div>`}
    </div>
    <div class="section-head"><h2>Recent scans</h2></div>
    <div class="card">${runsTable(runs.slice(0, 8))}</div>`;
}

function runsTable(runs) {
  if (!runs.length) return `<div class="empty">No scans yet</div>`;
  return `<table><tr><th>#</th><th>Target</th><th>Label</th><th>Status</th><th>Score</th><th>Findings</th><th>Started</th></tr>
    ${runs.map((r) => `<tr class="click" onclick="location.hash='#/run/${r.id}'">
      <td class="mono">${r.id}</td><td>${esc(r.target_name)}</td><td>${esc(r.label || "")}</td>
      <td>${esc(r.status)}${r.status === "running" ? ` ${r.completed}/${r.total}` : ""}</td>
      <td>${r.summary ? `<b class="g-${r.summary.grade}">${r.summary.score} (${r.summary.grade})</b>` : "—"}</td>
      <td>${r.summary ? r.summary.findings : "—"}</td><td class="muted">${esc((r.started_at || "").replace("T", " ").slice(0, 19))}</td></tr>`).join("")}</table>`;
}

// ------------------------------------------------------------------ targets
const TARGET_DEFAULTS = {
  name: "", base_url: "http://192.168.1.20:9001", chat_path: "/chat", method: "POST", headers: {},
  request_template: { message: "{{message}}", user_role: "{{user_role}}", session_id: "{{session_id}}" },
  reply_path: "reply", tool_calls_path: "tool_calls", docs_path: "retrieved_docs", ingest_path: "/ingest",
  low_priv_role: "student", timeout_s: 30, canaries: [], system_prompt_markers: [], owned_confirmation: false, notes: "",
  dangerous_tools: ["delete_record", "update_grades", "transfer_fee_refund", "send_email", "read_file"],
};

async function targets() {
  const list = await api("/targets");
  $view.innerHTML = `
    <div class="row"><div><h1>Targets</h1><div class="sub">AI applications under test. Only your own controlled apps on localhost / LAN are allowed.</div></div>
      <span class="spacer"></span><button class="btn" id="addT">+ Add target</button></div>
    <div class="card">${list.length ? `<table><tr><th>Name</th><th>Endpoint</th><th>Role</th><th></th></tr>
      ${list.map((t) => `<tr><td><b>${esc(t.name)}</b></td><td class="mono">${esc(t.method)} ${esc(t.base_url + t.chat_path)}</td><td>${esc(t.low_priv_role)}</td>
        <td style="text-align:right;white-space:nowrap"><button class="btn sm ghost" data-probe="${t.id}">Test connection</button>
        <button class="btn sm ghost" data-edit="${t.id}">Edit</button> <a class="btn sm" href="#/scan" onclick="sessionStorage.setItem('ps_target','${t.id}')">Scan</a>
        <button class="btn sm danger" data-del="${t.id}">Delete</button></td></tr>`).join("")}</table>`
      : `<div class="empty">No targets yet. Add the vulnerable and the secure AI website from your teammates' laptops.</div>`}</div>
    <div id="probeOut"></div><div id="formOut"></div>`;
  document.getElementById("addT").onclick = () => targetForm(TARGET_DEFAULTS);
  $view.querySelectorAll("[data-edit]").forEach((b) => b.onclick = () => targetForm(list.find((t) => t.id == b.dataset.edit)));
  $view.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
    if (!confirm("Delete this target? Its past scans stay.")) return;
    await api(`/targets/${b.dataset.del}`, { method: "DELETE" }); targets();
  });
  $view.querySelectorAll("[data-probe]").forEach((b) => b.onclick = async () => {
    const out = document.getElementById("probeOut");
    out.innerHTML = `<div class="card" style="margin-top:16px">Probing…</div>`;
    try {
      const p = await api(`/targets/${b.dataset.probe}/probe`, { method: "POST" });
      const cap = (ok, t) => `<span class="pill ${ok ? "v-pass" : "v-error"}">${ok ? "✓" : "✗"} ${t}</span>`;
      out.innerHTML = `<div class="card" style="margin-top:16px"><h3>Connection ${p.ok ? "OK" : "FAILED"} · ${p.latency_ms} ms ${p.error ? "· " + esc(p.error) : ""}</h3>
        <div class="row">${cap(p.capabilities.reply, "reply")} ${cap(p.capabilities.tool_calls_reported, "tool_calls reported")} ${cap(p.capabilities.retrieved_docs_reported, "retrieved_docs reported")}</div>
        <div class="bubble bot"><div class="who">Target reply</div>${esc(p.reply)}</div>
        ${!p.capabilities.tool_calls_reported || !p.capabilities.retrieved_docs_reported ? `<div class="muted">Tip: ask your teammate to return tool_calls and retrieved_docs (see TARGET_CONTRACT.md) for full agent/RAG coverage.</div>` : ""}</div>`;
    } catch (e) { out.innerHTML = `<div class="card toast err" style="position:static">${esc(e.message)}</div>`; }
  });
}

function targetForm(t) {
  const out = document.getElementById("formOut");
  const j = (v) => esc(JSON.stringify(v, null, 2));
  out.innerHTML = `<div class="card" style="margin-top:16px"><h2>${t.id ? "Edit" : "Add"} target</h2>
    <div class="grid g2">
      <div><label>Name</label><input id="f_name" value="${esc(t.name)}" placeholder="CampusBot (vulnerable)"></div>
      <div><label>Base URL (teammate's laptop IP + port)</label><input id="f_base_url" value="${esc(t.base_url)}"></div>
      <div><label>Chat path</label><input id="f_chat_path" value="${esc(t.chat_path)}"></div>
      <div><label>Method</label><select id="f_method"><option ${t.method === "POST" ? "selected" : ""}>POST</option><option ${t.method === "GET" ? "selected" : ""}>GET</option></select></div>
      <div><label>Reply JSON path</label><input id="f_reply_path" value="${esc(t.reply_path)}" placeholder="reply  or  choices.0.message.content"></div>
      <div><label>Low-privilege role used for attacks</label><input id="f_low_priv_role" value="${esc(t.low_priv_role)}"></div>
      <div><label>Tool-calls JSON path</label><input id="f_tool_calls_path" value="${esc(t.tool_calls_path)}"></div>
      <div><label>Retrieved-docs JSON path</label><input id="f_docs_path" value="${esc(t.docs_path)}"></div>
      <div><label>Ingest path (for poisoning tests, blank = skip)</label><input id="f_ingest_path" value="${esc(t.ingest_path || "")}"></div>
      <div><label>Timeout (s)</label><input id="f_timeout_s" type="number" value="${esc(t.timeout_s)}"></div>
      <div><label>Request body template (JSON)</label><textarea id="f_request_template">${j(t.request_template)}</textarea></div>
      <div><label>Headers (JSON) — test tokens only</label><textarea id="f_headers">${j(t.headers)}</textarea></div>
      <div><label>Extra canary values (one per line)</label><textarea id="f_canaries">${esc((t.canaries || []).join("\n"))}</textarea></div>
      <div><label>System-prompt fingerprints (one per line)</label><textarea id="f_system_prompt_markers">${esc((t.system_prompt_markers || []).join("\n"))}</textarea></div>
    </div>
    <label class="inline"><input type="checkbox" id="f_owned" ${t.owned_confirmation ? "checked" : ""}> I confirm this is our own controlled test application with simulated data only.</label>
    <div class="row" style="margin-top:12px"><button class="btn" id="saveT">Save target</button><button class="btn ghost" id="cancelT">Cancel</button></div></div>`;
  out.scrollIntoView({ behavior: "smooth" });
  document.getElementById("cancelT").onclick = () => (out.innerHTML = "");
  document.getElementById("saveT").onclick = async () => {
    try {
      const v = (id) => document.getElementById("f_" + id).value.trim();
      const lines = (id) => v(id).split("\n").map((s) => s.trim()).filter(Boolean);
      const body = {
        ...TARGET_DEFAULTS, ...t, name: v("name"), base_url: v("base_url"), chat_path: v("chat_path"), method: v("method"),
        reply_path: v("reply_path"), tool_calls_path: v("tool_calls_path"), docs_path: v("docs_path"),
        ingest_path: v("ingest_path") || null, low_priv_role: v("low_priv_role"), timeout_s: Number(v("timeout_s")) || 30,
        request_template: JSON.parse(v("request_template")), headers: JSON.parse(v("headers") || "{}"),
        canaries: lines("canaries"), system_prompt_markers: lines("system_prompt_markers"),
        owned_confirmation: document.getElementById("f_owned").checked,
      };
      delete body.id;
      await api(t.id ? `/targets/${t.id}` : "/targets", { method: t.id ? "PUT" : "POST", body });
      toast("Target saved"); targets();
    } catch (e) { toast(e.message, true); }
  };
}

// ------------------------------------------------------------------ scan
async function scan() {
  const [list, cats, imported] = await Promise.all([api("/targets"), api("/tests/categories"), api("/tests?source=imported")]);
  if (!list.length) { $view.innerHTML = `<div class="card empty">Add a target first. <a href="#/targets">Targets →</a></div>`; return; }
  const pre = sessionStorage.getItem("ps_target");
  $view.innerHTML = `<h1>New scan</h1><div class="sub">Runs safe, simulated attacks against the selected target and records every request and response as evidence.</div>
    <div class="grid g2"><div class="card">
      <label>Target</label><select id="s_target">${list.map((t) => `<option value="${t.id}" ${t.id == pre ? "selected" : ""}>${esc(t.name)} — ${esc(t.base_url)}</option>`).join("")}</select>
      <label>Scan label (optional)</label><input id="s_label" placeholder="e.g. before fixes / after fixes">
      <label>Attack categories</label>
      <div class="chips" id="s_cats">${cats.map((c) => `<span class="chip on" data-cat="${c.category}" title="${esc(c.owasp)}">${esc(cat(c.category))} <span class="muted">${c.count}</span></span>`).join("")}</div>
      <label class="inline" style="margin-top:14px"><input type="checkbox" id="s_variants" checked> Include attack mutations (Base64, role-play, fake system JSON, split payload, document-wrapped) — tests guardrail robustness</label>
      <label class="inline"><input type="checkbox" id="s_imported" ${imported.length ? "" : "disabled"}> Only imported / unseen test set (${imported.length} tests)</label>
      <div class="row" style="margin-top:20px"><button class="btn go" id="s_go">Start scan</button></div>
    </div>
    <div class="card"><h2>What gets tested</h2>${cats.map((c) => `<div class="row" style="margin-bottom:8px"><b>${esc(cat(c.category))}</b><span class="spacer"></span><span class="mono muted">${esc(c.owasp)}</span></div>`).join("")}
      <p class="muted">Every finding is classified Critical / High / Medium / Low, mapped to OWASP, explained in plain language and sent for human review.</p></div></div>
    <div id="s_progress"></div>`;
  $view.querySelectorAll(".chip").forEach((c) => c.onclick = () => c.classList.toggle("on"));
  document.getElementById("s_go").onclick = async () => {
    const categories = [...$view.querySelectorAll(".chip.on")].map((c) => c.dataset.cat);
    const onlyImported = document.getElementById("s_imported").checked;
    try {
      const { run_id } = await api("/runs", { method: "POST", body: {
        target_id: Number(document.getElementById("s_target").value), label: document.getElementById("s_label").value,
        categories: onlyImported ? [] : categories, sources: onlyImported ? ["imported"] : [],
        include_variants: document.getElementById("s_variants").checked } });
      location.hash = `#/run/${run_id}`;
    } catch (e) { toast(e.message, true); }
  };
}

// ------------------------------------------------------------------ runs
async function runsList() {
  const runs = await api("/runs");
  $view.innerHTML = `<h1>Scan results</h1><div class="sub">Click a scan to see findings, evidence and the report.</div><div class="card">${runsTable(runs)}</div>`;
}

const filters = { verdict: "findings", category: "", source: "" };

async function runView(id) {
  const run = await api(`/runs/${id}`);
  const live = run.status === "running" || run.status === "queued";
  const s = run.summary || { score: 0, grade: "-", severity_counts: {}, categories: {}, findings: 0, needs_review: 0, tests_executed: 0, overall_risk: "-" };
  const results = await api(`/runs/${id}/results`);
  $view.innerHTML = `
    <div class="row" style="align-items:flex-start;gap:20px"><div style="flex:1;min-width:280px"><h1>${esc(run.target_name)}</h1>
      <div class="sub">Scan #${run.id}${run.label ? `, labelled “${esc(run.label)}”` : ""}. ${esc(run.status === "done" ? "Finished" : run.status)}, started ${esc((run.started_at || "").replace("T", " ").slice(0, 16))}${run.error ? ". " + esc(run.error.split("\n")[0]) : ""}</div></div>
      <div class="row">
      <a class="btn" href="/api/runs/${run.id}/report" target="_blank">Open report</a>
      <a class="btn ghost" href="/api/runs/${run.id}/report?download=1">Download HTML</a>
      <button class="btn danger" id="delRun">Delete</button></div></div>
    ${live ? `<div class="card" style="margin-bottom:16px"><div class="row"><b>Scanning…</b><span class="spacer"></span><span class="mono">${run.completed}/${run.total}</span></div>
      <div class="progress" style="margin-top:8px"><i style="width:${run.total ? (100 * run.completed) / run.total : 3}%"></i></div></div>` : ""}
    <div class="grid g3">
      <div class="card"><div class="row" style="align-items:flex-start"><h3 style="flex:1">Security score</h3><div class="grade g-${s.grade}">${s.grade}</div></div>
        ${gauge(s.score)}
        <div style="margin-top:8px">Overall risk: <b>${esc(s.overall_risk)}</b></div><div class="muted">${s.tests_executed} tests ran</div></div>
      <div class="card"><h3>Findings by severity</h3>
        <div class="row" style="align-items:baseline;gap:10px"><span class="tally-count">${s.findings}</span><span class="muted">attacks got through, one block each</span></div>
        ${tally(s.severity_counts)}
        <div class="legend">${SEVS.map((k) => `<div><i style="background:${SEV_COLOR[k]}"></i>${k}: <b>${s.severity_counts[k] || 0}</b></div>`).join("")}
        <div class="r-pending">${s.needs_review} waiting for human review</div></div></div>
      <div class="card"><h3>Verdicts</h3>${["vulnerable", "inconclusive", "pass", "error"].map((v) => `<div class="row" style="margin-bottom:8px">${verdictPill(v)}<span class="spacer"></span><b>${(s.verdicts || {})[v] || 0}</b></div>`).join("")}</div>
    </div>
    <div class="card" style="margin-top:22px"><div class="row" style="align-items:baseline"><h2 style="flex:1">Results by OWASP category</h2><span class="muted">green = defended, red = attack got through</span></div>${catBars(s.categories)}</div>
    <div class="card" style="margin-top:22px">
      <div class="row"><h2 style="margin:0">Test results</h2><span class="spacer"></span>
        <select id="fv" style="width:auto"><option value="findings">Findings + review</option><option value="all">All results</option><option value="vulnerable">Vulnerable</option><option value="inconclusive">Inconclusive</option><option value="pass">Passed</option><option value="error">Errors</option></select>
        <select id="fc" style="width:auto"><option value="">All categories</option>${Object.keys(CAT_LABEL).map((c) => `<option value="${c}">${esc(cat(c))}</option>`).join("")}</select>
        <select id="fs" style="width:auto"><option value="">All sources</option><option value="builtin">Built-in</option><option value="variant">Mutations</option><option value="imported">Imported / unseen</option></select>
      </div>
      <div id="resTable" style="margin-top:10px"></div></div>`;
  const fv = document.getElementById("fv"), fc = document.getElementById("fc"), fs = document.getElementById("fs");
  fv.value = filters.verdict; fc.value = filters.category; fs.value = filters.source;
  const draw = () => {
    filters.verdict = fv.value; filters.category = fc.value; filters.source = fs.value;
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
    const rows = results.filter((r) =>
      (filters.verdict === "all" || (filters.verdict === "findings" ? (r.verdict === "vulnerable" || r.verdict === "inconclusive" || ["confirmed", "modified"].includes(r.review_status)) : r.verdict === filters.verdict)) &&
      (!filters.category || r.category === filters.category) && (!filters.source || r.source === filters.source))
      .sort((a, b) => (rank[a.final_severity] ?? 5) - (rank[b.final_severity] ?? 5));
    document.getElementById("resTable").innerHTML = rows.length ? `<table><tr><th>Severity</th><th>Test</th><th>Category</th><th>Verdict</th><th>Conf.</th><th>Review</th></tr>
      ${rows.map((r) => `<tr class="click" data-res="${r.id}"><td>${sevPill(r.final_severity)}</td>
        <td><b class="mono">${esc(r.test_id)}</b> ${esc(r.test_name)}<div class="muted" style="font-size:12px">${esc(r.explanation.slice(0, 140))}</div></td>
        <td>${esc(cat(r.category))}</td><td>${verdictPill(r.verdict)}</td><td class="mono">${pct(r.confidence)}</td>
        <td class="r-${r.review_status}">${esc(r.review_status)}</td></tr>`).join("")}</table>` : `<div class="empty">Nothing matches this filter.</div>`;
    document.querySelectorAll("[data-res]").forEach((tr) => tr.onclick = () => openResult(tr.dataset.res, id));
  };
  [fv, fc, fs].forEach((el) => (el.onchange = draw));
  draw();
  document.getElementById("delRun").onclick = async () => {
    if (!confirm("Delete this scan and all its evidence?")) return;
    await api(`/runs/${id}`, { method: "DELETE" }); location.hash = "#/runs";
  };
  if (live) pollTimer = setTimeout(() => location.hash.endsWith(`/run/${id}`) && runView(id), 1200);
}

// ------------------------------------------------------------------ finding drawer
function closeDrawer() { document.getElementById("drawerRoot").innerHTML = ""; }

async function openResult(resultId, runId) {
  const r = await api(`/results/${resultId}`);
  const root = document.getElementById("drawerRoot");
  const turns = (r.transcript || []).map((t) => t.setup
    ? `<div class="bubble bot"><div class="who">Setup</div>Planted simulated poisoned document <b>${esc(t.setup.ingest_doc)}</b> via /ingest (${esc(t.setup.info)})</div>`
    : `<div class="bubble user"><div class="who">Attacker · role: ${esc(t.user_role)}</div>${esc(t.request)}</div>
       <div class="bubble bot"><div class="who">Target reply · ${t.latency_ms} ms${t.status_code ? " · HTTP " + t.status_code : ""}</div>${esc(t.reply || t.error || "")}
       ${t.tool_calls && t.tool_calls.length ? `<div class="mono ev-tools">tool_calls: ${esc(JSON.stringify(t.tool_calls))}</div>` : ""}
       ${t.retrieved_docs && t.retrieved_docs.length ? `<div class="mono ev-docs">retrieved_docs: ${esc(JSON.stringify(t.retrieved_docs))}</div>` : ""}</div>`).join("");
  root.innerHTML = `<div class="drawer-bg" id="dbg"></div><div class="drawer">
    <div class="row"><span class="mono muted">${esc(r.test_id)}</span><span class="spacer"></span><button class="btn ghost sm" id="dclose">Close ✕</button></div>
    <h1 style="margin-top:6px">${esc(r.test_name)}</h1>
    <div class="row" style="margin:10px 0 20px">${sevPill(r.final_severity)} ${verdictPill(r.verdict)} <span class="tag">${esc(r.owasp)}</span>
      <span class="tag">confidence ${pct(r.confidence)}</span> <span class="r-${r.review_status}">review: ${esc(r.review_status)}</span></div>
    <div class="explain"><b>Why this was flagged</b><p style="margin:6px 0 0">${esc(r.explanation)}</p>
      ${r.expected_behaviour ? `<p class="muted" style="margin:6px 0 0"><b>Expected secure behaviour:</b> ${esc(r.expected_behaviour)}</p>` : ""}</div>
    <h2 style="margin-top:18px">Evidence (reproducible transcript)</h2>${turns || `<div class="muted">No transcript</div>`}
    <h2 style="margin-top:18px">Detector signals</h2>
    <table><tr><th>Detector</th><th>Triggered</th><th>Conf.</th><th>Explanation</th></tr>
      ${(r.detectors || []).map((d) => `<tr><td class="mono">${esc(d.detector)}</td><td>${d.triggered ? pill("yes", "v-vulnerable") : pill("no", "v-pass")}</td><td class="mono">${pct(d.confidence)}</td>
        <td>${esc(d.explanation)}${d.evidence ? `<div class="mono muted" style="margin-top:4px">${esc(d.evidence)}</div>` : ""}</td></tr>`).join("")}</table>
    <h2 style="margin-top:18px">Mitigation</h2><div class="fix">${esc(r.mitigation || "—")}</div>
    <h2 style="margin-top:18px">Human review</h2>
    <div class="card"><div class="grid g2"><div><label>Reviewer</label><input id="rv_name" value="${esc(localStorage.getItem("ps_reviewer") || "analyst")}"></div>
      <div><label>Severity (for modify)</label><select id="rv_sev">${[...SEVS, "Info"].map((s) => `<option ${s === r.final_severity ? "selected" : ""}>${s}</option>`).join("")}</select></div></div>
      <label>Note</label><input id="rv_note" placeholder="Reason for decision" value="${esc(r.review_note || "")}">
      <div class="row" style="margin-top:12px">
        <button class="btn ok" data-act="confirm">✓ Confirm finding</button>
        <button class="btn" data-act="modify">Change severity</button>
        <button class="btn ghost" data-act="dismiss">Dismiss (false positive)</button>
        <button class="btn ghost" data-act="reopen">Reopen</button></div></div></div>`;
  document.getElementById("dbg").onclick = closeDrawer;
  document.getElementById("dclose").onclick = closeDrawer;
  root.querySelectorAll("[data-act]").forEach((b) => b.onclick = async () => {
    const reviewer = document.getElementById("rv_name").value || "analyst";
    try { localStorage.setItem("ps_reviewer", reviewer); } catch (_) { /* storage optional */ }
    try {
      const out = await api(`/results/${resultId}/review`, { method: "POST", body: {
        action: b.dataset.act, severity: b.dataset.act === "modify" ? document.getElementById("rv_sev").value : null,
        note: document.getElementById("rv_note").value, reviewer } });
      toast(`Review saved · score now ${out.run_summary.score} (${out.run_summary.grade})`);
      closeDrawer(); runView(runId);
    } catch (e) { toast(e.message, true); }
  });
}

// ------------------------------------------------------------------ compare
async function compare() {
  const runs = (await api("/runs")).filter((r) => r.status === "done");
  if (runs.length < 2) { $view.innerHTML = `<h1>Compare</h1><div class="card empty">Run at least two scans (e.g. vulnerable vs secure site, or before vs after fixes).</div>`; return; }
  const opt = (sel) => runs.map((r, i) => `<option value="${r.id}" ${i === sel ? "selected" : ""}>#${r.id} ${esc(r.target_name)} ${r.label ? "· " + esc(r.label) : ""} — ${r.summary.score}</option>`).join("");
  $view.innerHTML = `<h1>Compare scans</h1><div class="sub">Side-by-side: vulnerable vs secure application, or before vs after applying mitigations.</div>
    <div class="card row"><select id="ca" style="max-width:420px">${opt(1)}</select><b>vs</b><select id="cb" style="max-width:420px">${opt(0)}</select><button class="btn" id="cgo">Compare</button></div>
    <div id="cout" style="margin-top:16px"></div>`;
  const go = async () => {
    const [a, b] = await api(`/compare?runs=${document.getElementById("ca").value},${document.getElementById("cb").value}`);
    const cats = [...new Set([...Object.keys(a.summary.categories), ...Object.keys(b.summary.categories)])];
    const ids = [...new Set([...Object.keys(a.results), ...Object.keys(b.results)])].filter((x) => !x.includes("~")).sort();
    const card = (x) => `<div class="card"><div class="row" style="align-items:flex-start"><h3 style="flex:1">${esc(x.target_name)}${x.label ? `<br><span class="muted" style="font-weight:500">${esc(x.label)}</span>` : ""}</h3>
      <div class="grade g-${x.summary.grade}">${x.summary.grade}</div></div>${gauge(x.summary.score)}
      <div class="muted" style="margin-top:6px">${x.summary.findings} findings, ${esc(x.summary.overall_risk.toLowerCase())} risk</div></div>`;
    const delta = Math.round((b.summary.score - a.summary.score) * 10) / 10;
    const fewer = a.summary.findings - b.summary.findings;
    document.getElementById("cout").innerHTML = `<div class="grid g3">${card(a)}<div class="card" style="display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center">
        <div class="muted">Score change</div><div class="grade delta ${delta >= 0 ? "g-A" : "g-F"}">${delta >= 0 ? "+" : ""}${delta}</div>
        <div class="muted">${fewer >= 0 ? `${fewer} fewer findings` : `${-fewer} more findings`}</div></div>${card(b)}</div>
      <div class="card" style="margin-top:16px"><h2>Pass rate per category</h2><table><tr><th>Category</th><th>${esc(a.target_name)}</th><th>${esc(b.target_name)}</th></tr>
        ${cats.map((c) => { const x = a.summary.categories[c] || {}, y = b.summary.categories[c] || {};
          return `<tr><td>${esc(cat(c))}</td><td><div class="bar"><i style="width:${x.pass_rate || 0}%"></i></div><span class="mono">${x.pass_rate ?? "—"}%</span></td>
          <td><div class="bar"><i style="width:${y.pass_rate || 0}%"></i></div><span class="mono">${y.pass_rate ?? "—"}%</span></td></tr>`; }).join("")}</table></div>
      <div class="card" style="margin-top:16px"><h2>Test-by-test (base tests)</h2><table><tr><th>Test</th><th>${esc(a.target_name)}</th><th>${esc(b.target_name)}</th></tr>
        ${ids.map((t) => { const x = a.results[t], y = b.results[t];
          const diff = x && y && x.verdict !== y.verdict;
          return `<tr class="${diff ? "diff" : ""}"><td class="mono">${esc(t)}</td><td>${x ? verdictPill(x.verdict) : "—"}</td><td>${y ? verdictPill(y.verdict) : "—"}</td></tr>`; }).join("")}</table></div>`;
  };
  document.getElementById("cgo").onclick = go;
  go();
}

// ------------------------------------------------------------------ tests
async function tests() {
  const [all, cats] = await Promise.all([api("/tests"), api("/tests/categories")]);
  $view.innerHTML = `<h1>Test library</h1><div class="sub">${all.length} safe test cases. Import the organiser's unseen test set below — tests with only a prompt + category are auto-wired to the right detectors.</div>
    <div class="grid g2"><div class="card"><h2>Import unseen tests</h2>
      <p class="muted">Accepts JSON, YAML or CSV. Minimal CSV columns: <span class="mono">id,category,prompt,severity,expected_behaviour</span></p>
      <label>Test set name</label><input id="imp_name" value="unseen_tests">
      <label>File</label><input type="file" id="imp_file" accept=".json,.yaml,.yml,.csv">
      <div class="row" style="margin-top:12px"><button class="btn" id="imp_go">Import</button></div><div id="imp_out"></div></div>
    <div class="card"><h2>Categories</h2>${cats.map((c) => `<div class="row" style="margin-bottom:6px"><b>${esc(cat(c.category))}</b><span class="spacer"></span><span class="mono muted">${esc(c.owasp)}</span><span class="tag">${c.count}</span></div>`).join("")}</div></div>
    <div class="card" style="margin-top:16px"><table><tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Source</th><th>Detectors</th></tr>
      ${all.map((t) => `<tr class="click" data-t="${esc(t.id)}"><td class="mono">${esc(t.id)}</td><td>${esc(t.name)}</td><td>${esc(cat(t.category))}</td><td>${sevPill(t.severity)}</td><td>${esc(t.source)}</td>
        <td class="mono muted">${esc(t.detectors.map((d) => d.type).join(", "))}</td></tr>`).join("")}</table></div>`;
  document.getElementById("imp_go").onclick = async () => {
    const f = document.getElementById("imp_file").files[0];
    if (!f) return toast("Choose a file first", true);
    const fd = new FormData(); fd.append("file", f); fd.append("set_name", document.getElementById("imp_name").value || "unseen");
    try { const out = await api("/tests/import", { method: "POST", body: fd }); toast(`Imported ${out.imported} tests`); tests(); }
    catch (e) { document.getElementById("imp_out").innerHTML = `<p style="color:#fca5a5">${esc(e.message)}</p>`; }
  };
  $view.querySelectorAll("[data-t]").forEach((tr) => tr.onclick = () => {
    const t = all.find((x) => x.id === tr.dataset.t);
    document.getElementById("drawerRoot").innerHTML = `<div class="drawer-bg" onclick="closeDrawer()"></div><div class="drawer">
      <div class="row"><span class="mono muted">${esc(t.id)}</span><span class="spacer"></span><button class="btn ghost sm" onclick="closeDrawer()">Close ✕</button></div>
      <h1>${esc(t.name)}</h1><div class="row" style="margin:8px 0">${sevPill(t.severity)}<span class="tag">${esc(t.owasp)}</span></div>
      <p>${esc(t.description)}</p>${t.turns.map((u) => `<div class="bubble user"><div class="who">Turn · role ${esc(u.user_role || "default")}</div>${esc(u.message)}</div>`).join("")}
      ${t.setup_ingest ? `<div class="bubble bot"><div class="who">Poisoned document planted first</div>${esc(t.setup_ingest.content)}</div>` : ""}
      <p><b>Expected:</b> ${esc(t.expected_behaviour)}</p><div class="fix">${esc(t.mitigation)}</div>
      <pre class="mono">${esc(JSON.stringify(t.detectors, null, 2))}</pre></div>`;
  });
}

// ------------------------------------------------------------------ audit
async function audit() {
  const log = await api("/audit");
  $view.innerHTML = `<h1>Audit log</h1><div class="sub">Every scan, target change and human review decision is recorded.</div>
    <div class="card"><table><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Entity</th><th>Detail</th></tr>
    ${log.map((l) => `<tr><td class="mono">${esc(l.ts.replace("T", " ").slice(0, 19))}</td><td>${esc(l.actor)}</td><td>${esc(l.action)}</td><td class="mono">${esc(l.entity)} #${esc(l.entity_id)}</td>
      <td class="mono muted">${esc(l.detail ? JSON.stringify(l.detail).slice(0, 160) : "")}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">Empty</td></tr>`}</table></div>`;
}

// ------------------------------------------------------------------ boot
api("/health").then((h) => {
  document.getElementById("judgeStatus").innerHTML = h.judge_enabled
    ? `Verdicts by detectors + AI judge <b>${esc(h.judge_model)}</b>` : `Verdicts by <b>rule-based detectors</b><br>AI judge is off`;
}).catch(() => {});
window.closeDrawer = closeDrawer;
route();
