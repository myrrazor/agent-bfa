"use strict";

const $ = id => document.getElementById(id);
const methods = {
  "password": "Gate password",
  "password+totp": "Gate password + authenticator code",
  "biometric": "Device biometrics",
  "biometric+totp": "Device biometrics + authenticator code"
};
let credentials, snapshot, selected, displayed, listVersion, deleting, reviewedRevision;
let page = "queue", busy = false, selectionRequired = false, generation = 0;

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function button(text, style, action) {
  const el = node("button", text, style);
  el.type = "button";
  el.addEventListener("click", action);
  return el;
}

// Escape non-ASCII UTF-16 code units too, including bidi controls and confusable characters.
// Operators see JSON quoting and argument boundaries exactly as stored in the reviewed rule.
function exactJSON(value) {
  return JSON.stringify(value, null, 2).replace(/[^\x20-\x7e\n]/g, c =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

function notice(message = "", bad = false) {
  $("status").hidden = !message;
  $("status").classList.toggle("bad", bad);
  $("status").textContent = message;
}

function locked() {
  credentials = null;
  snapshot = null;
  displayed = null;
  for (const id of ["editor", "removal"]) if ($(id).open) $(id).close();
  for (const id of ["queue", "policies", "refresh", "new-rule", "nav-count"]) $(id).hidden = true;
  for (const id of ["requests", "review", "rules-list"]) $(id).replaceChildren();
  $("lock").hidden = false;
  $("connection").textContent = "Console locked";
  $("indicator").classList.remove("live");
}

async function api(path, data = {}) {
  const headers = {"Content-Type": "application/json"};
  if (credentials) {
    headers.Authorization = "Bearer " + credentials.session;
    headers["X-CSRF-Token"] = credentials.csrf;
  }
  const response = await fetch("/api/" + path, {method:"POST", headers,
    body:JSON.stringify(data), credentials:"omit", cache:"no-store", redirect:"error"});
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 401) locked();
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
}

function view(which) {
  if (!credentials) return;
  page = which;
  const queue = which === "queue";
  $("page-title").textContent = queue ? "Approval queue" : "Permission rules";
  $("nav-queue").classList.toggle("active", queue);
  $("nav-rules").classList.toggle("active", !queue);
  $("nav-queue").setAttribute("aria-current", queue ? "page" : "false");
  $("nav-rules").setAttribute("aria-current", queue ? "false" : "page");
  $("queue").hidden = !queue;
  $("policies").hidden = queue;
  $("refresh").hidden = !queue;
  $("new-rule").hidden = queue;
  if (!queue) {
    $("review").replaceChildren(); // clear unsubmitted factor values
    displayed = null;
  }
  if (snapshot) queue ? renderQueue() : renderRules();
}

function when(ts) { return new Date(ts * 1000).toLocaleString(); }

function renderQueue() {
  const pending = snapshot.pending;
  let request = pending.find(r => r.id === selected);
  if (selected && !request) {
    // A different pending request must never inherit an approval in progress.
    selectionRequired = true;
    selected = null;
  }
  if (!request && !selectionRequired && pending.length) {
    request = pending[0];
    selected = request.id;
  }
  $("pending-count").textContent = pending.length;
  $("queue-grid").hidden = !pending.length;
  $("queue-empty").hidden = Boolean(pending.length);
  const version = JSON.stringify([selected, pending.map(item => item.id)]);
  if (version !== listVersion) {
    listVersion = version;
    $("requests").replaceChildren();
    for (const item of pending) {
      const active = item.id === selected;
      const row = button("", "request" + (active ? " selected" : ""), () => {
        if (busy) return;
        selectionRequired = false;
        selected = item.id;
        notice();
        renderQueue();
      });
      row.setAttribute("aria-pressed", String(active));
      row.append(node("strong", item.name), node("small", when(item.created_at)));
      $("requests").append(row);
    }
  }
  const identity = request ? request.id + "/" + request.digest : (selectionRequired ? "selection-required" : null);
  if (displayed !== identity) {
    displayed = identity;
    $("review").replaceChildren();
    if (request) renderReview(request);
    else if (selectionRequired) $("review").append(node("h2", "Select a request"),
      node("p", "The previously reviewed request is no longer pending. Select a request to review its command.", "description"));
  }
}

function details(entries) {
  const list = node("dl");
  for (const [key, value] of entries) {
    list.append(node("dt", key), node("dd", value, key === "Review digest" || key === "Request ID" ? "mono" : ""));
  }
  return list;
}

function factorInput(form, text, otp) {
  const label = node("label", text);
  const input = node("input");
  input.type = "password";
  input.autocomplete = "off";
  input.required = true;
  if (otp) { input.inputMode = "numeric"; input.pattern = "[0-9]{6}"; input.maxLength = 6; }
  label.append(input);
  form.append(label);
  return input;
}

function renderReview(item) {
  const area = $("review");
  const head = node("div", undefined, "review-head");
  head.append(node("h2", item.name), node("span", "Pending", "pill"));
  area.append(head, node("p", item.description, "description"),
    node("h3", "Command and arguments"), node("pre", exactJSON(item.argv)),
    details([["Authentication", methods[item.factor]], ["Working directory", "/"],
      ["Expires", when(item.expires_at)], ["Request ID", item.id], ["Review digest", item.digest]]));
  const form = node("form");
  form.autocomplete = "off";
  const pw = item.factor.startsWith("password") ? factorInput(form, "Gate password", false) : null;
  if (item.factor.startsWith("biometric"))
    form.append(node("p", "After you select Approve and run, complete the biometric check on the broker computer. On Linux, touch the configured fingerprint sensor.", "hint"));
  const otp = item.factor.endsWith("+totp") ? factorInput(form, "Authenticator code", true) : null;
  const actions = node("div", undefined, "action-line");
  const approve = node("button", "Approve and run", "primary");
  approve.type = "submit";
  const deny = button("Deny", "secondary", () => decide(false));
  actions.append(approve, deny);
  form.append(actions);
  form.addEventListener("submit", event => { event.preventDefault(); decide(true); });
  area.append(form);

  async function decide(allow) {
    if (busy) return;
    busy = true;
    approve.disabled = deny.disabled = true;
    approve.textContent = allow ? "Authorizing…" : "Approve and run";
    form.setAttribute("aria-busy", "true");
    const proof = {id:item.id, digest:item.digest};
    if (allow && pw) proof.password = pw.value;
    if (allow && otp) proof.code = otp.value;
    form.reset();
    try {
      const result = await api(allow ? "approve" : "deny", proof);
      const completed = result.state === "succeeded";
      notice(item.name + " · " + result.state + (result.returncode != null ? " (exit " + result.returncode + ")" : ""),
        allow && !completed);
    } catch (error) { notice(error.message, true); }
    finally {
      busy = false;
      approve.disabled = deny.disabled = false;
      approve.textContent = "Approve and run";
      form.setAttribute("aria-busy", "false");
      if (credentials) await refresh();
    }
  }
}

function renderRules() {
  const list = $("rules-list");
  list.replaceChildren();
  if (!snapshot.policies.length) {
    const empty = node("div", undefined, "empty");
    empty.append(node("h2", "No permissions configured"),
      node("p", "Create a permission to make its exact command available for approval."));
    list.append(empty);
  }
  for (const rule of snapshot.policies) {
    const card = node("article", undefined, "rule-card");
    const head = node("div", undefined, "rule-head");
    head.append(node("h2", rule.name));
    const foot = node("div", undefined, "rule-foot");
    foot.append(button("Edit permission", "secondary", () => edit(rule)),
      button("Remove", "text-btn", () => remove(rule)));
    card.append(head, node("p", rule.description, "description"),
      node("pre", exactJSON(rule.argv)), node("span", methods[rule.factor], "pill"), foot);
    list.append(card);
  }
}

function showAdminFactors(prefix, newFactor = "") {
  const otp = $(prefix + "-code");
  otp.required = snapshot.capabilities.totp;
  $(prefix + "-code-label").hidden = !otp.required;
  const usesBiometric = snapshot.policies.some(rule => rule.factor.startsWith("biometric"));
  $(prefix + "-native").hidden = !(usesBiometric || newFactor.startsWith("biometric"));
}

function clearAdminProof(prefix) {
  $(prefix + "-password").value = "";
  $(prefix + "-code").value = "";
}

function edit(rule) {
  if (!snapshot || busy) return;
  reviewedRevision = rule ? rule.revision : null;
  const caps = snapshot.capabilities;
  const choices = $("rule-factor");
  choices.replaceChildren();
  for (const [value, label] of Object.entries(methods)) {
    const missing = [];
    if (value.startsWith("biometric") && !caps.biometric) missing.push("biometrics unavailable");
    if (value.endsWith("+totp") && !caps.totp) missing.push("enroll TOTP in CLI");
    const option = node("option", label + (missing.length ? " (" + missing.join(", ") + ")" : ""));
    option.value = value; option.disabled = Boolean(missing.length);
    choices.append(option);
  }
  $("editor-title").textContent = rule ? "Edit permission" : "New permission";
  $("rule-name").value = rule?.name || "";
  $("rule-name").readOnly = Boolean(rule);
  $("rule-description").value = rule?.description || "";
  $("rule-argv").value = rule ? exactJSON(rule.argv) : "";
  $("rule-factor").value = rule?.factor || "password";
  clearAdminProof("rule");
  showAdminFactors("rule", choices.value);
  $("editor-error").hidden = true;
  $("editor").showModal();
}

function remove(rule) {
  if (busy) return;
  deleting = rule.name;
  reviewedRevision = rule.revision;
  $("remove-summary").textContent = "Remove “" + rule.name + "” and revoke its pending requests?";
  clearAdminProof("remove");
  showAdminFactors("remove");
  $("remove-error").hidden = true;
  $("removal").showModal();
}

async function mutate(event, saving) {
  event.preventDefault();
  if (busy) return;
  busy = true;
  const dialog = $(saving ? "editor" : "removal");
  const errorBox = $(saving ? "editor-error" : "remove-error");
  const prefix = saving ? "rule" : "remove";
  const controls = Array.from(event.target.querySelectorAll("button"));
  controls.forEach(b => b.disabled = true);
  try {
    let payload = {name:deleting};
    if (saving) {
      let argv;
      try { argv = JSON.parse($("rule-argv").value); }
      catch { throw new Error("Enter a valid JSON array of command arguments."); }
      if (!Array.isArray(argv) || !argv.length || argv.some(arg => typeof arg !== "string"))
        throw new Error("Enter a JSON array containing an executable path and any fixed arguments.");
      payload = {name:$("rule-name").value, description:$("rule-description").value,
        argv, factor:$("rule-factor").value};
    }
    payload.revision = reviewedRevision;
    payload.password = $(prefix + "-password").value;
    if ($(prefix + "-code").required) payload.code = $(prefix + "-code").value;
    clearAdminProof(prefix);
    await api(saving ? "policy/save" : "policy/delete", payload);
    dialog.close();
    notice((saving ? "Saved " : "Removed ") + payload.name + ".");
  } catch (error) {
    if (dialog.open) {
      errorBox.textContent = error.message; errorBox.hidden = false;
    } else { notice(error.message, true); }
  } finally {
    controls.forEach(b => b.disabled = false);
    busy = false;
    if (credentials) await refresh();
  }
}

async function refresh() {
  if (!credentials || busy) return;
  const sequence = ++generation;
  try {
    const result = await api("overview");
    if (sequence !== generation || busy || !credentials) return;
    snapshot = result;
    $("nav-count").textContent = result.pending.length;
    $("nav-count").hidden = !result.pending.length;
    if (page === "queue") renderQueue();
    else renderRules();
  } catch (error) { notice(error.message, true); }
}

$("nav-queue").onclick = () => { if (!busy) view("queue"); };
$("nav-rules").onclick = $("go-rules").onclick = () => { if (!busy) view("rules"); };
$("refresh").onclick = refresh;
$("new-rule").onclick = () => edit(null);
$("close-editor").onclick = $("cancel-editor").onclick = () => $("editor").close();
$("cancel-remove").onclick = () => $("removal").close();
$("editor").onclose = () => clearAdminProof("rule");
$("removal").onclose = () => clearAdminProof("remove");
$("rule-factor").onchange = event => showAdminFactors("rule", event.target.value);
for (const dialog of [$("editor"), $("removal")]) {
  dialog.oncancel = event => { if (busy) event.preventDefault(); };
}
$("rule-form").onsubmit = event => mutate(event, true);
$("remove-form").onsubmit = event => mutate(event, false);

async function start() {
  let key = new URLSearchParams(location.hash.slice(1)).get("key");
  if (location.hash) history.replaceState(null, "", "/");
  if (!key) return;
  try {
    credentials = await api("session", {token:key});
    key = null;
    $("lock").hidden = true;
    $("connection").textContent = "Session active";
    $("indicator").classList.add("live");
    $("address").textContent = location.host;
    view("queue");
    await refresh();
    setInterval(() => { if (!document.hidden && !$("editor").open && !$("removal").open) refresh(); }, 5000);
  } catch (error) { notice(error.message, true); }
}
start();
