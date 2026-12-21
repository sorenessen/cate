"use strict";
// CATE app page. Every value from a job, a flow or a run is shown as text, never as HTML.

const $ = (id) => document.getElementById(id);
const state = { meta: null, jobs: [], job: null, dirty: false, run: null, poll: null, checkTimer: null, lastCheck: null };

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
    const btn = el("button", { type: "button", "aria-current": state.job && state.job.name === j.name ? "true" : "false",
      onclick: () => openJob(j.name) }, j.name, kind);
    list.append(el("li", {}, btn));
  }
  $("noJobs").hidden = state.jobs.length > 0;
}

function confirmLeave() {
  return !state.dirty || confirm("This job has unsaved changes. Leave without saving?");
}

async function openJob(name) {
  if (state.job && state.job.name === name) return;
  if (!confirmLeave()) return;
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
  $("welcome").hidden = true;
  $("editor").hidden = false;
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
    const files = $("runFiles");
    files.replaceChildren();
    const sorted = [...view.files].sort((a, b) => (b.endsWith(".report.html") ? 1 : 0) - (a.endsWith(".report.html") ? 1 : 0));
    for (const f of sorted) {
      const main = f.endsWith(".report.html");
      files.append(el("li", {}, el("a", { href: `/api/runs/${encodeURIComponent(view.id)}/files/${encodeURIComponent(f)}`,
        target: "_blank", rel: "noopener noreferrer", class: main ? "main-report" : "", text: main ? "Open report" : f })));
    }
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
    $("editor").hidden = true;
    $("welcome").hidden = false;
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

  const wanted = decodeURIComponent(location.hash.slice(1));
  if (wanted && state.jobs.some((j) => j.name === wanted)) await openJob(wanted);
}

init().catch((e) => {
  document.body.prepend(el("p", { class: "error", text: `The app could not load: ${e.message}` }));
});
