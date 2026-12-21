"use strict";
// CATE app page. Every value from a job, a flow or a run is shown as text, never as HTML.

const $ = (id) => document.getElementById(id);
const state = { meta: null, jobs: [], job: null, dirty: false, run: null, poll: null, checkTimer: null, lastCheck: null, view: "welcome",
  history: [], picked: [], historyPoll: null };

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "text") node.textContent = v;
    else if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v === true) node.setAttribute(k, "");
    else if (v !== false && v != null) node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `The app answered ${res.status}.`);
  return data;
}

// ---------- jobs list ----------
async function loadJobs() {
  state.jobs = await api("GET", "/api/jobs");
  const list = $("jobList");
  list.replaceChildren();
  for (const j of state.jobs) {
    const kind = j.error ? el("span", { class: "kind-tag bad", text: "Cannot be read" })
      : el("span", { class: "kind-tag", text: j.command === "http-flow" ? "Step by step" : "Try many values" });
    const btn = el("button", { type: "button", "data-job": j.name,
      "aria-current": String(state.view === "editor" && !!state.job && state.job.name === j.name),
      onclick: () => openJob(j.name) }, j.name, kind);
    list.append(el("li", {}, btn));
  }
  $("noJobs").hidden = state.jobs.length > 0;
}

function confirmLeave() {
  return !state.dirty || confirm("This job has unsaved changes. Leave without saving?");
}

function showView(view) {
  state.view = view;
  for (const v of ["welcome", "history", "editor"]) $(v).hidden = v !== view;
  $("historyBtn").setAttribute("aria-current", String(view === "history"));
  for (const b of $("jobList").querySelectorAll("button")) {
    b.setAttribute("aria-current", String(view === "editor" && !!state.job && b.dataset.job === state.job.name));
  }
  if (view !== "history") clearTimeout(state.historyPoll);
}

async function openJob(name) {
  if (state.job && state.job.name === name) { // back from the history page, with any edits still there
    showView("editor");
    location.hash = encodeURIComponent(name);
    return;
  }
  if (!confirmLeave()) {
    if (state.view === "editor") window.history.replaceState(null, "", `#${encodeURIComponent(state.job.name)}`);
    return;
  }
  try {
    const data = await api("GET", `/api/jobs/${encodeURIComponent(name)}`);
    state.job = { name: data.name, command: data.command, description: data.description, settings: data.settings };
    state.dirty = false;
    state.run = null;
    location.hash = encodeURIComponent(name);
    showEditor();
    renderCheck(data.check);
    resetRun();
    await loadJobs();
  } catch (e) {
    alert(e.message);
  }
}

// ---------- editor ----------
function showEditor() {
  showView("editor");
  $("jobTitle").textContent = state.job.name;
  $("jobDesc").value = state.job.description || "";
  for (const r of document.querySelectorAll('input[name="command"]')) r.checked = r.value === state.job.command;
  selectTab("settings");
  renderFields();
  updateSaveState();
}

function limitNote(key) {
  const l = state.meta.limits || {};
  if (key === "max_rps" && l.max_rps != null) return `Limit: ${l.max_rps} per second`;
  if (key === "concurrency" && l.max_concurrency != null) return `Limit: ${l.max_concurrency} at once`;
  if (key === "env" && l.allowed_envs) return `Allowed: ${l.allowed_envs.join(", ") || "none"}`;
  return null;
}

function setValue(key, value) {
  state.job.settings[key] = value;
  markDirty();
}

function inputFor(f) {
  const id = `f_${f.key}`;
  const v = state.job.settings[f.key];
  if (f.kind === "switch") {
    return el("label", { class: "switch" }, el("input", { type: "checkbox", id, checked: !!v,
      onchange: (e) => setValue(f.key, e.target.checked) }), "On");
  }
  if (f.kind === "choice" || (f.key === "flow")) {
    const choices = f.key === "flow" ? ((state.lastCheck && state.lastCheck.flow && state.lastCheck.flow.flows) || []) : f.choices;
    const sel = el("select", { id, onchange: (e) => setValue(f.key, e.target.value) },
      el("option", { value: "", text: f.key === "flow" ? "Choose a flow" : (f.default != null && f.default !== "default" ? `Default (${f.default})` : "Default") }));
    const all = v && !choices.includes(v) ? [...choices, v] : choices;
    for (const c of all) sel.append(el("option", { value: c, text: c, selected: c === v }));
    return sel;
  }
  if (f.kind === "list") {
    return el("textarea", { id, rows: 3, spellcheck: "false", oninput: (e) => setValue(f.key, e.target.value.split("\n")) },
      (Array.isArray(v) ? v : v ? [v] : []).join("\n"));
  }
  if (f.kind === "vars") return varsEditor(f, v || {});
  const attrs = { id, value: v ?? "", spellcheck: "false", autocomplete: "off", oninput: (e) => setValue(f.key, e.target.value) };
  if (f.kind === "number") Object.assign(attrs, { type: "number", step: "any", min: "0", placeholder: f.default != null ? String(f.default) : "" });
  else attrs.type = "text";
  if (f.key === "flows_file" || f.key === "wordlist") attrs.list = "tomlFiles";
  if (f.key === "flows_file") attrs.placeholder = "flows.toml";
  return el("input", attrs);
}

function varsEditor(f, vars) {
  const box = el("div", { class: "vars", id: `f_${f.key}` });
  const pairs = Object.entries(vars);
  const sync = () => {
    const out = {};
    for (const row of box.querySelectorAll(".pair")) {
      const [k, val] = row.querySelectorAll("input");
      if (k.value.trim()) out[k.value.trim()] = val.value;
    }
    setValue(f.key, out);
  };
  const addRow = (k = "", val = "") => {
    const row = el("div", { class: "pair" },
      el("input", { value: k, placeholder: "name", "aria-label": "Variable name", oninput: sync, spellcheck: "false" }),
      el("input", { value: val, placeholder: "value, or ${NAME} for a secret", "aria-label": "Variable value", oninput: sync, spellcheck: "false" }),
      el("button", { type: "button", class: "btn ghost small", "aria-label": "Remove variable", text: "Remove",
        onclick: () => { row.remove(); sync(); } }));
    box.insertBefore(row, addBtn);
  };
  const addBtn = el("button", { type: "button", class: "btn ghost small", text: "Add variable", onclick: () => addRow() });
  box.append(addBtn);
  for (const [k, val] of pairs) addRow(k, val);
  return box;
}

function renderFields() {
  const box = $("fields");
  box.replaceChildren();
  const fields = state.meta.commands[state.job.command] || [];
  const groups = [];
  for (const f of fields) {
    let g = groups.find((x) => x.name === f.group);
    if (!g) groups.push((g = { name: f.group, fields: [] }));
    g.fields.push(f);
  }
  const datalist = el("datalist", { id: "tomlFiles" });
  for (const t of state.meta.toml_files) datalist.append(el("option", { value: t }));
  box.append(datalist);
  for (const g of groups) {
    const section = el("div", {});
    for (const f of g.fields) {
      const labelTag = f.kind === "vars" || f.kind === "switch" ? el("span", { class: "label", text: f.label })
        : el("label", { for: `f_${f.key}`, text: f.label });
      const row = el("div", { class: "field" }, labelTag, inputFor(f));
      if (f.help) row.append(el("div", { class: "help", text: f.help }));
      const note = limitNote(f.key);
      if (note) row.append(el("div", { class: "limit", text: note }));
      section.append(row);
      if (f.key === "flow") section.append(el("div", { id: "flowSteps" }));
    }
    if (g.name === "More options") {
      box.append(el("details", { class: "more" }, el("summary", { text: `More options (${g.fields.length})` }), section));
    } else {
      box.append(el("h3", { text: g.name }), section);
    }
  }
  renderSteps();
}

function renderSteps() {
  const box = $("flowSteps");
  if (!box) return;
  box.replaceChildren();
  const flow = state.lastCheck && state.lastCheck.flow;
  if (!flow || !flow.steps || !flow.steps.length) return;
  const table = el("table", { class: "steps" },
    el("thead", {}, el("tr", {}, el("th", { text: "#" }), el("th", { text: "Step" }), el("th", { text: "Request" }))));
  const body = el("tbody");
  flow.steps.forEach((s, i) => body.append(el("tr", {}, el("td", { text: String(i + 1) }), el("td", { text: s.name }),
    el("td", { class: "mono", text: `${s.method} ${s.url}` }))));
  table.append(body);
  box.append(el("p", { class: "muted", text: flow.description || "Steps in this flow. Editing steps here comes in a later version; edit the flows file for now." }), table);
}

function markDirty() {
  state.dirty = true;
  clearProduction(); // a changed job needs a fresh confirmation
  updateSaveState();
  clearTimeout(state.checkTimer);
  state.checkTimer = setTimeout(runCheck, 350);
}

function updateSaveState() {
  $("saveBtn").disabled = !state.dirty;
  $("saveState").textContent = state.dirty ? "Unsaved changes" : "Saved";
  $("unsavedNotice").hidden = !state.dirty;
  $("runBtn").disabled = state.dirty || !!(state.run && !state.run.done);
  $("previewBtn").disabled = state.dirty;
  $("prodWrap").hidden = !(state.needsProdOk || state.job.settings.env === "prod");
}

function clearProduction() {
  state.needsProdOk = false;
  $("prodOk").checked = false;
  $("prodHelp").hidden = true;
}

// The run was refused, or would be, because the target counts as production.
function showProductionHelp(needed) {
  if (needed) state.needsProdOk = true;
  $("prodHelp").hidden = !needed;
  updateSaveState();
}

async function runCheck() {
  if (!state.job) return;
  try {
    const before = JSON.stringify((state.lastCheck && state.lastCheck.flow && state.lastCheck.flow.flows) || []);
    const check = await api("POST", "/api/check", { command: state.job.command, settings: state.job.settings });
    renderCheck(check);
    const after = JSON.stringify((check.flow && check.flow.flows) || []);
    if (before !== after) refreshFlowChoices();
  } catch (e) {
    renderCheck({ problems: [e.message], warnings: [] });
  }
}

function refreshFlowChoices() {
  const sel = $("f_flow");
  if (!sel) return;
  const field = state.meta.commands["http-flow"].find((f) => f.key === "flow");
  sel.replaceWith(inputFor(field));
}

function renderCheck(check) {
  state.lastCheck = check;
  const box = $("checkBox");
  box.replaceChildren();
  const list = (cls, title, items) => {
    if (!items.length) return;
    const ul = el("ul");
    for (const t of items) ul.append(el("li", { text: t }));
    box.append(el("div", { class: cls }, el("strong", { text: title }), ul));
  };
  list("problems", "Fix before saving:", check.problems || []);
  list("warnings", "Before running:", check.warnings || []);
  if (!(check.problems || []).length && !(check.warnings || []).length) box.append(el("p", { class: "ok", text: "Ready to save and run." }));
  renderSteps();
}

async function save() {
  try {
    const body = { command: state.job.command, description: $("jobDesc").value, settings: state.job.settings };
    const res = await api("PUT", `/api/jobs/${encodeURIComponent(state.job.name)}`, body);
    renderCheck(res.check);
    if (res.saved) {
      state.dirty = false;
      updateSaveState();
      await loadJobs();
    } else {
      $("saveState").textContent = "Not saved: fix the problems listed above.";
    }
  } catch (e) {
    $("saveState").textContent = e.message;
  }
}

// ---------- run ----------
function resetRun({ keepProduction = false } = {}) {
  clearInterval(state.poll);
  state.poll = null;
  $("runLog").textContent = "";
  $("runFiles").replaceChildren();
  $("runStatus").hidden = true;
  $("stopBtn").hidden = true;
  if (!keepProduction) clearProduction();
  updateSaveState();
}

const OUTCOME_CLASS = { passed: "passed", "failed the release gate": "gate", failed: "failed", stopped: "stopped", "did not run": "norun", running: "running" };

function showRun(view) {
  state.run = view;
  $("runStatus").hidden = false;
  $("runBadge").textContent = view.outcome === "running" ? "Running" : view.outcome[0].toUpperCase() + view.outcome.slice(1);
  $("runBadge").className = `badge ${OUTCOME_CLASS[view.outcome] || ""}`;
  $("runElapsed").textContent = `${view.elapsed} s`;
  $("stopBtn").hidden = view.done;
  if (view.lines.length) {
    const log = $("runLog");
    const atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
    log.textContent += (log.textContent ? "\n" : "") + view.lines.join("\n");
    if (atEnd) log.scrollTop = log.scrollHeight;
  }
  if (view.done) {
    showProductionHelp(view.needs_prod_ok);
    $("runFiles").replaceChildren(...fileLinks(view).children);
  }
  updateSaveState();
}

async function preview() {
  resetRun({ keepProduction: true });
  $("runLog").textContent = "Checking…";
  try {
    const res = await api("POST", `/api/jobs/${encodeURIComponent(state.job.name)}/preview`, { i_understand_prod: $("prodOk").checked });
    $("runLog").textContent = res.output || "(no output)";
    $("runStatus").hidden = false;
    $("runBadge").textContent = res.ok ? "Preview: would run" : "Preview: would be refused";
    $("runBadge").className = `badge ${res.ok ? "passed" : "failed"}`;
    $("runElapsed").textContent = "Nothing was sent.";
    showProductionHelp(res.needs_prod_ok);
  } catch (e) {
    $("runLog").textContent = e.message;
  }
}

async function startRun() {
  const prod = $("prodOk").checked;
  resetRun({ keepProduction: true });
  $("prodOk").checked = false; // confirmed for this run only
  try {
    let view = await api("POST", `/api/jobs/${encodeURIComponent(state.job.name)}/run`, { i_understand_prod: prod });
    showRun(view);
    let next = view.next;
    state.poll = setInterval(async () => {
      try {
        view = await api("GET", `/api/runs/${encodeURIComponent(view.id)}?since=${next}`);
        next = view.next;
        showRun(view);
        if (view.done) clearInterval(state.poll);
      } catch (e) {
        clearInterval(state.poll);
        $("runLog").textContent += `\n${e.message}`;
      }
    }, 700);
  } catch (e) {
    $("runLog").textContent = e.message;
  }
}

async function stopRun() {
  if (!state.run) return;
  try {
    await api("POST", `/api/runs/${encodeURIComponent(state.run.id)}/stop`, {});
  } catch (e) {
    $("runLog").textContent += `\n${e.message}`;
  }
}

// ---------- history ----------
const cap = (s) => s[0].toUpperCase() + s.slice(1);
const when = (seconds) => new Date(seconds * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const badge = (outcome) => el("span", { class: `badge ${OUTCOME_CLASS[outcome] || "norun"}`, text: cap(outcome) });
const orDash = (v, unit = "") => (v == null || v === "" ? "–" : `${v}${unit}`);
const requestWord = (r) => (r.command === "http-flow" ? "Steps" : "Requests");
const errorWord = (r) => (r.command === "http-flow" ? "Failed steps" : "Errors");

function openHistory(...ids) {
  const wanted = `#/history${ids.length ? `/${ids.join("/")}` : ""}`;
  if (location.hash === wanted) route();
  else location.hash = wanted; // the hashchange event shows it
}

async function showHistory(ids) {
  showView("history");
  clearTimeout(state.historyPoll);
  const here = location.hash;
  $("historyError").textContent = "";
  $("historyIntro").hidden = $("historyList").hidden = ids.length > 0;
  $("historyDetail").hidden = !ids.length;
  try {
    let running;
    if (ids.length) {
      const runs = await Promise.all(ids.map((id) => api("GET", `/api/history/${encodeURIComponent(id)}`)));
      if (location.hash !== here) return; // moved on while loading
      if (runs.length === 2) renderCompare(runs.sort((a, b) => a.started - b.started));
      else renderRunDetail(runs[0]);
      running = runs.some((r) => r.outcome === "running");
    } else {
      const data = await api("GET", "/api/history");
      if (location.hash !== here) return;
      state.history = data.runs;
      state.historyTotal = data.total;
      renderHistory();
      running = data.runs.some((r) => r.outcome === "running");
    }
    if (running) state.historyPoll = setTimeout(() => showHistory(ids), 2000);
  } catch (e) {
    if (location.hash !== here) return;
    $("historyTitle").textContent = "Run history";
    $("historyDetail").replaceChildren(backButton());
    $("historyError").textContent = e.message;
  }
}

function fillFilter(id, all, values) {
  const sel = $(id);
  const chosen = values.includes(sel.value) ? sel.value : "";
  sel.replaceChildren(el("option", { value: "", text: all }));
  for (const v of values) sel.append(el("option", { value: v, text: id === "historyOutcome" ? cap(v) : v, selected: v === chosen }));
}

function renderHistory() {
  $("historyTitle").textContent = "Run history";
  fillFilter("historyJob", "All jobs", [...new Set(state.history.map((r) => r.job).filter(Boolean))].sort());
  fillFilter("historyOutcome", "All results", [...new Set(state.history.map((r) => r.outcome))].sort());
  const job = $("historyJob").value;
  const outcome = $("historyOutcome").value;
  const rows = state.history.filter((r) => (!job || r.job === job) && (!outcome || r.outcome === outcome));
  state.picked = state.picked.filter((id) => rows.some((r) => r.id === id));
  const older = state.historyTotal - state.history.length;
  $("historyCount").textContent = `${rows.length} ${rows.length === 1 ? "run" : "runs"}`
    + (older > 0 ? `. ${older} older ones are still in runs/ but not listed.` : "");
  const box = $("historyRows");
  if (!rows.length) {
    box.replaceChildren(el("p", { class: "muted", text: state.history.length ? "No runs match these filters."
      : "No runs yet. Open a job, choose Run, and its result will be kept here." }));
    updateCompare();
    return;
  }
  const head = el("tr");
  for (const h of ["Compare", "Started", "Job", "Result", "Severity", "Requests or steps", "Errors", "Time"]) head.append(el("th", { scope: "col", text: h }));
  const body = el("tbody");
  for (const r of rows) {
    const name = `${orDash(r.job)}, ${when(r.started)}`;
    body.append(el("tr", {},
      el("td", {}, el("input", { type: "checkbox", checked: state.picked.includes(r.id), "data-run": r.id,
        disabled: r.outcome === "running", "aria-label": `Compare ${name}`, onchange: (e) => pick(r.id, e.target.checked) })),
      el("td", {}, el("a", { href: `#/history/${r.id}`, "aria-label": `Open ${name}`, text: when(r.started) })),
      el("td", {}, orDash(r.job), r.target ? el("div", { class: "target mono", title: r.target, text: r.target }) : null),
      el("td", {}, badge(r.outcome)),
      el("td", { text: r.severity ? cap(r.severity) : "–" }),
      el("td", { text: orDash(r.requests) }),
      el("td", { text: orDash(r.errors) }),
      el("td", { text: orDash(r.elapsed, " s") })));
  }
  box.replaceChildren(el("table", { class: "steps runs" }, el("thead", {}, head), body));
  updateCompare();
}

function pick(id, on) {
  state.picked = state.picked.filter((x) => x !== id);
  if (on) state.picked.push(id);
  updateCompare();
}

function updateCompare() {
  const n = state.picked.length;
  $("compareBtn").disabled = n !== 2;
  $("compareBtn").textContent = n === 2 ? "Compare 2 runs" : "Tick 2 runs to compare";
  for (const box of $("historyRows").querySelectorAll("input[data-run]")) {
    const run = state.history.find((r) => r.id === box.dataset.run);
    box.disabled = run.outcome === "running" || (n >= 2 && !box.checked);
  }
}

const backButton = () => el("button", { type: "button", class: "btn ghost small", text: "Back to all runs", onclick: () => openHistory() });

function fileLinks(run) {
  const list = el("ul", { class: "files" });
  const sorted = [...run.files].sort((a, b) => b.endsWith(".report.html") - a.endsWith(".report.html"));
  for (const f of sorted) {
    const main = f.endsWith(".report.html");
    list.append(el("li", {}, el("a", { href: `/api/runs/${encodeURIComponent(run.id)}/files/${encodeURIComponent(f)}`,
      target: "_blank", rel: "noopener noreferrer", class: main ? "main-report" : "", text: main ? "Open report" : f })));
  }
  return list;
}

const latencyLabel = { p50_ms: "Typical answer time (median)", p90_ms: "90% answered within", p99_ms: "99% answered within", avg_ms: "Average answer time" };
const inMs = (v) => (v == null ? "–" : `${Math.round(v * 10) / 10} ms`);
const statuses = (r) => Object.entries(r.status_counts).map(([code, n]) => `${code}: ${n}`).join(", ") || "–";
const asText = (v) => (v == null ? "not set" : typeof v === "object" ? JSON.stringify(v) : String(v));

// What a run found, as [label, text] rows. Both pages use it, so they always agree.
function resultRows(r) {
  const rows = [["Severity", r.severity ? cap(r.severity) : "–"], [requestWord(r), orDash(r.requests)], [errorWord(r), orDash(r.errors)]];
  if (r.command !== "http-flow") rows.push(["Status codes", statuses(r)]);
  for (const [k, label] of Object.entries(latencyLabel)) if (k in r.latency) rows.push([label, inMs(r.latency[k])]);
  rows.push(["Run time", orDash(r.elapsed, " s")]);
  return rows;
}

const settingLabel = (command, key) => ((state.meta.commands[command] || []).find((f) => f.key === key) || { label: key }).label;

function renderRunDetail(r) {
  $("historyTitle").textContent = `${r.job || "Unknown job"}, ${when(r.started)}`;
  const box = $("historyDetail");
  const again = el("button", { type: "button", class: "btn small", text: "Run this job again", disabled: r.same_test == null || r.outcome === "running",
    onclick: () => runAgain(r.job) });
  const actions = el("div", { class: "row" }, backButton(), again);
  if (r.outcome === "running") {
    actions.append(el("button", { type: "button", class: "btn danger small", text: "Stop", onclick: async () => {
      try { await api("POST", `/api/runs/${encodeURIComponent(r.id)}/stop`, {}); openHistory(r.id); } catch (e) { $("historyError").textContent = e.message; }
    } }));
  }
  const parts = [actions];
  if (r.same_test == null) parts.push(el("p", { class: "muted", text: "This job has been deleted or cannot be read, so it cannot be run again from here." }));
  else if (!r.same_test) parts.push(el("p", { class: "notice", text: "The job's settings have changed since this run. Running it again uses the settings it has now." }));
  parts.push(el("div", { class: "run-status" }, badge(r.outcome), el("span", { class: "mono target-line", text: r.target || "" })));
  if (r.outcome === "did not finish") parts.push(el("p", { class: "muted", text: "The app closed before this run ended, so its result was not recorded." }));
  if (r.findings.length) {
    const ul = el("ul");
    for (const f of r.findings) ul.append(el("li", { text: f }));
    parts.push(el("h3", { text: "What it found" }), ul);
  }
  parts.push(fileLinks(r));
  const table = (rows) => {
    const body = el("tbody");
    for (const [k, v] of rows) body.append(el("tr", {}, el("th", { scope: "row", text: k }), el("td", { text: v })));
    return el("table", { class: "steps facts" }, body);
  };
  parts.push(el("h3", { text: "Numbers" }), table(resultRows(r)));
  const settings = Object.entries(r.settings).map(([k, v]) => [settingLabel(r.command, k), asText(v)]);
  if (settings.length) parts.push(el("h3", { text: "Settings used" }), table(settings));
  if (r.output) parts.push(el("details", { class: "more", open: r.outcome === "did not run" }, el("summary", { text: "What the run printed" }),
    el("pre", { class: "log", tabindex: "0", text: r.output })));
  box.replaceChildren(...parts);
}

// Opens the job's Run tab instead of sending at once: a person starts every run, and confirms production each time.
async function runAgain(name) {
  await openJob(name);
  if (state.view === "editor" && state.job && state.job.name === name) {
    selectTab("run");
    $("runBtn").focus();
  }
}

function renderCompare([a, b]) {
  $("historyTitle").textContent = "Compare two runs";
  const head = el("tr", {}, el("td"));
  for (const [r, label] of [[a, "Earlier"], [b, "Later"]]) {
    head.append(el("th", { scope: "col" }, `${label}: `, el("a", { href: `#/history/${r.id}`, text: `${orDash(r.job)}, ${when(r.started)}` })));
  }
  const body = el("tbody");
  const timings = new Set([...Object.values(latencyLabel), "Run time"]); // these always vary a little, so they are not flagged
  const add = (label, x, y) => {
    const differs = !timings.has(label) && String(x) !== String(y);
    body.append(el("tr", { class: differs ? "differs" : "" }, el("th", { scope: "row" }, label, differs ? el("span", { class: "diff-tag", text: "Different" }) : null),
      el("td", {}, x), el("td", {}, y)));
  };
  add("Result", cap(a.outcome), cap(b.outcome));
  add("Target", orDash(a.target), orDash(b.target));
  const right = new Map(resultRows(b));
  const left = new Map(resultRows(a));
  for (const k of new Set([...left.keys(), ...right.keys()])) add(k, left.get(k) ?? "–", right.get(k) ?? "–");
  add("Findings", a.findings.join(" ") || "None", b.findings.join(" ") || "None");

  const changed = [...new Set([...Object.keys(a.settings), ...Object.keys(b.settings)])]
    .map((k) => [k, asText(a.settings[k]), asText(b.settings[k])]).filter(([, x, y]) => x !== y);
  const parts = [backButton()];
  if (changed.length || a.command !== b.command) {
    parts.push(el("p", { class: "notice", text: "These runs did not use the same settings, so a different result may come from the settings and not the target." }));
  }
  parts.push(el("div", { class: "table-wrap" }, el("table", { class: "steps compare" }, el("thead", {}, head), body)));
  parts.push(el("h3", { text: "Settings that differ" }));
  if (changed.length) {
    const rows = el("tbody");
    for (const [k, x, y] of changed) rows.append(el("tr", {}, el("th", { scope: "row", text: settingLabel(k in a.settings ? a.command : b.command, k) }), el("td", { text: x }), el("td", { text: y })));
    parts.push(el("div", { class: "table-wrap" }, el("table", { class: "steps compare" }, rows)));
  } else {
    parts.push(el("p", { class: "muted", text: "None. Both runs used the same settings. The word list or flows file may still have changed between them." }));
  }
  $("historyDetail").replaceChildren(...parts);
}

// ---------- addresses: #job-name, #/history, #/history/<run>, #/history/<run>/<run> ----------
async function route() {
  const hash = location.hash.slice(1);
  if (hash === "/history" || hash.startsWith("/history/")) return showHistory(hash.split("/").slice(2, 4).filter(Boolean));
  let name = "";
  try { name = decodeURIComponent(hash); } catch { /* not an address this page made */ }
  if (name && state.jobs.some((j) => j.name === name)) {
    if (state.view !== "editor" || !state.job || state.job.name !== name) await openJob(name);
  } else if (!hash && state.view === "history") {
    showView(state.job ? "editor" : "welcome");
  }
}

// ---------- tabs, header, new job ----------
function selectTab(which) {
  const settings = which === "settings";
  $("tabSettings").setAttribute("aria-selected", String(settings));
  $("tabRun").setAttribute("aria-selected", String(!settings));
  $("panelSettings").hidden = !settings;
  $("panelRun").hidden = settings;
}

function renderLimits() {
  const l = state.meta.limits;
  const panel = $("limitsPanel");
  panel.replaceChildren();
  if (l.error) {
    panel.append(el("p", { class: "error", text: `${l.error} Every run will be refused until it is fixed.` }));
    $("limitsBtn").textContent = "Safety limits: problem";
    return;
  }
  if (!l.lines.length) {
    panel.append(el("p", { text: "No limits file found, so only CATE's built-in checks apply. A security officer can set limits in ~/.config/cate/limits.toml or cate-limits.toml in this folder." }));
    return;
  }
  const ul = el("ul");
  for (const line of l.lines) ul.append(el("li", { class: "mono", text: line }));
  panel.append(el("p", { text: "No job can go above these limits. They are set in files, not in this app." }), ul);
}

async function createJob(ev) {
  ev.preventDefault();
  const name = $("newJobName").value.trim();
  $("newJobError").textContent = "";
  if (!confirmLeave()) return;
  try {
    const res = await api("POST", `/api/jobs/${encodeURIComponent(name)}`, { command: "http-fuzz", settings: {} });
    void res;
  } catch (e) {
    $("newJobError").textContent = e.message;
    return;
  }
  $("newJobForm").hidden = true;
  state.dirty = false;
  state.job = null;
  await loadJobs();
  await openJob(name);
}

async function copyJob() {
  const name = prompt("Name for the copy:", `${state.job.name}-copy`);
  if (!name) return;
  try {
    await api("POST", `/api/jobs/${encodeURIComponent(state.job.name)}/copy`, { name });
    state.dirty = false;
    await loadJobs();
    await openJob(name);
  } catch (e) {
    alert(e.message);
  }
}

async function deleteJob() {
  if (!confirm(`Delete the job ${state.job.name}? Its file is moved to jobs/.deleted, so it can be restored.`)) return;
  try {
    await api("DELETE", `/api/jobs/${encodeURIComponent(state.job.name)}`);
    state.job = null;
    state.dirty = false;
    location.hash = "";
    showView("welcome");
    await loadJobs();
  } catch (e) {
    alert(e.message);
  }
}

async function init() {
  state.meta = await api("GET", "/api/meta");
  $("folder").textContent = state.meta.folder;
  renderLimits();
  await loadJobs();

  $("limitsBtn").addEventListener("click", () => {
    const open = $("limitsPanel").hidden;
    $("limitsPanel").hidden = !open;
    $("limitsBtn").setAttribute("aria-expanded", String(open));
  });
  $("historyBtn").addEventListener("click", () => openHistory());
  $("historyJob").addEventListener("change", renderHistory);
  $("historyOutcome").addEventListener("change", renderHistory);
  $("compareBtn").addEventListener("click", () => openHistory(...state.picked));
  $("newJobBtn").addEventListener("click", () => { $("newJobForm").hidden = false; $("newJobName").focus(); });
  $("newJobCancel").addEventListener("click", () => { $("newJobForm").hidden = true; });
  $("newJobForm").addEventListener("submit", createJob);
  $("tabSettings").addEventListener("click", () => selectTab("settings"));
  $("tabRun").addEventListener("click", () => selectTab("run"));
  $("saveBtn").addEventListener("click", save);
  $("jobDesc").addEventListener("input", markDirty);
  $("copyBtn").addEventListener("click", copyJob);
  $("deleteBtn").addEventListener("click", deleteJob);
  $("previewBtn").addEventListener("click", preview);
  $("runBtn").addEventListener("click", startRun);
  $("stopBtn").addEventListener("click", stopRun);
  for (const r of document.querySelectorAll('input[name="command"]')) {
    r.addEventListener("change", () => {
      state.job.command = r.value;
      const keep = new Set(state.meta.commands[r.value].map((f) => f.key));
      for (const k of Object.keys(state.job.settings)) if (!keep.has(k)) delete state.job.settings[k];
      state.lastCheck = null;
      renderFields();
      markDirty();
    });
  }
  window.addEventListener("beforeunload", (e) => { if (state.dirty) e.preventDefault(); });

  window.addEventListener("hashchange", route);
  await route();
}

init().catch((e) => {
  document.body.prepend(el("p", { class: "error", text: `The app could not load: ${e.message}` }));
});
