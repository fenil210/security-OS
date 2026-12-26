"use strict";
// No token persistence, HTML interpolation or external requests.
const byID = (id) => document.getElementById(id);
const el = Object.fromEntries(["locked","unlock-form","token","unlock","workspace","refresh","lock","queue","count","empty-detail","detail","tool","actor","expiry","target","state","arguments","request-id","args-hash","policy-hash","warning","approve","reject","notice","decision-dialog","decision-form","decision-title","decision-copy","confirmation-label","confirmation","cancel","confirm"].map(id => [id, byID(id)]));
let token = "";
let requests = [];
let chosen = null;
let decision = null;
let busy = false;
let generation = 0;
function notice(message, error = false) {
  el.notice.textContent = message;
  el.notice.classList.toggle("error", error);
  el.notice.hidden = !message;
}
function renderQueue() {
  el.queue.replaceChildren();
  el.count.textContent = String(requests.length);
  if (!requests.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No pending requests. Refresh when an agent asks for approval.";
    el.queue.append(empty);
  }
  for (const request of requests) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "request" + (request.request_id === chosen ? " selected" : "");
    button.setAttribute("aria-pressed", String(request.request_id === chosen));
    button.disabled = busy;
    const rowTitle = document.createElement("div");
    rowTitle.className = "request-title";
    const title = document.createElement("strong");
    title.textContent = request.tool;
    const short = document.createElement("span");
    short.className = "request-key";
    short.textContent = "#" + request.request_id.slice(0, 8);
    short.title = request.request_id;
    rowTitle.append(title, short);
    button.setAttribute("aria-label", request.tool + " from " + request.actor + ", request " + request.request_id.slice(0, 8));
    const actor = document.createElement("span");
    actor.textContent = request.actor + " · " + (request.unreadable ? "Arguments unavailable" : request.can_approve ? "Ready for review" : "Blocked by policy");
    if (!request.can_approve) actor.className = "blocked";
    const expiry = document.createElement("span");
    expiry.textContent = "Expires " + request.expires_at_utc;
    button.append(rowTitle, actor, expiry);
    button.addEventListener("click", () => { chosen = request.request_id; renderQueue(); renderDetail(); });
    el.queue.append(button);
  }
}
function renderDetail() {
  const request = requests.find(r => r.request_id === chosen);
  el.detail.hidden = !request;
  el["empty-detail"].hidden = !!request;
  if (!request) {
    el.arguments.textContent = "";
    for (const id of ["tool","actor","expiry","target","request-id","args-hash","policy-hash"]) el[id].textContent = "";
    return;
  }
  el.tool.textContent = request.tool;
  el.actor.textContent = request.actor;
  el.expiry.textContent = request.expires_at_utc;
  el.target.textContent = request.target_url || "Unavailable under current policy";
  el.arguments.textContent = request.unreadable ? "Arguments could not be decrypted. Approval is unavailable." : request.args_json;
  el["request-id"].textContent = request.request_id;
  el["args-hash"].textContent = request.args_sha256;
  el["policy-hash"].textContent = request.policy_sha256;
  const expired = Date.parse(request.expires_at_utc) <= Date.now();
  const permitted = request.can_approve && !request.unreadable && !expired;
  el.state.textContent = permitted ? "Ready for review" : expired ? "Expired" : "Blocked";
  el.state.classList.toggle("blocked", !permitted);
  el.warning.hidden = permitted;
  el.warning.textContent = request.unreadable ? "The request key may have changed. You can reject this unreadable request, but cannot approve it." : expired ? "This request has expired. Refresh the inbox." : "The current policy no longer allows this request.";
  el.approve.disabled = busy || !permitted;
  el.reject.disabled = busy || expired;
}
function setBusy(value) {
  busy = value;
  el.refresh.disabled = value;
  el.unlock.disabled = value;
  el.confirm.disabled = value || !decision || el.confirmation.value !== decision.action;
  el.cancel.disabled = value;
  renderQueue();
  renderDetail();
}
function lock() {
  generation++;
  token = "";
  requests = [];
  chosen = null;
  decision = null;
  el["decision-dialog"].close();
  el.confirmation.value = "";
  el.token.value = "";
  el.workspace.hidden = true;
  el.locked.hidden = false;
  setBusy(false);
  notice("");
  el.token.focus();
}
async function request(path, body) {
  let response;
  try { response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + token, ...(body ? {"Content-Type":"application/json"} : {}) },
    body: body ? JSON.stringify(body) : undefined,
    credentials:"omit", cache:"no-store", redirect:"error", signal:AbortSignal.timeout(15000)
  }); } catch { throw new Error("No definitive gateway response."); }
  if (!response.ok) {
    const error = new Error(response.status === 401 ? "Operator token was not accepted." : response.status === 403 ? "Request denied. Refresh the inbox and check the current policy." : "Gateway unavailable. Check the gateway and request key.");
    error.status = response.status;
    throw error;
  }
  try { return await response.json(); } catch { throw new Error("Invalid gateway response."); }
}
async function refresh(unlocking = false) {
  const run = generation;
  setBusy(true);
  notice("");
  try {
    const values = await request("/v1/requests");
    if (run !== generation) return;
    if (!Array.isArray(values)) throw new Error("Invalid inbox response.");
    requests = values;
    if (!requests.some(r => r.request_id === chosen)) chosen = requests[0]?.request_id || null;
    el.locked.hidden = true;
    el.workspace.hidden = false;
    if (!unlocking) notice("Inbox refreshed.");
  } catch (error) {
    if (run !== generation) return;
    if (unlocking || error.status === 401) lock();
    notice(error.message, true);
  } finally { if (run === generation) setBusy(false); }
}
el["unlock-form"].addEventListener("submit", event => {
  event.preventDefault();
  if (busy) return;
  token = el.token.value;
  el.token.value = "";
  refresh(true);
});
el.refresh.addEventListener("click", () => { if (!busy) refresh(); });
el.lock.addEventListener("click", lock);
function beginDecision(action) {
  const selected = requests.find(r => r.request_id === chosen);
  if (busy || !selected || Date.parse(selected.expires_at_utc) <= Date.now() ||
      (action === "approve" && (!selected.can_approve || selected.unreadable))) return;
  decision = { action, request_id:selected.request_id, args_sha256:selected.args_sha256, policy_sha256:selected.policy_sha256 };
  el["decision-title"].textContent = action === "approve" ? "Approve this request?" : "Reject this request?";
  el["decision-copy"].textContent = action === "approve" ?
    "Allow " + selected.actor + " to invoke " + selected.tool + " with the exact arguments shown once. No execution happens now." :
    "Reject the pending request from " + selected.actor + " for " + selected.tool + ". It cannot be approved later.";
  el["confirmation-label"].textContent = 'Type "' + action + '" to confirm';
  el.confirmation.value = "";
  el.confirm.disabled = true;
  el["decision-dialog"].showModal();
  el.confirmation.focus();
}
el.approve.addEventListener("click", () => beginDecision("approve"));
el.reject.addEventListener("click", () => beginDecision("reject"));
el.confirmation.addEventListener("input", () => { el.confirm.disabled = busy || !decision || el.confirmation.value !== decision.action; });
el.cancel.addEventListener("click", () => { if (!busy) el["decision-dialog"].close(); });
el["decision-dialog"].addEventListener("cancel", event => { if (busy) event.preventDefault(); });
el["decision-dialog"].addEventListener("close", () => { decision = null; el.confirmation.value = ""; });
el["decision-form"].addEventListener("submit", async event => {
  event.preventDefault();
  if (busy || !decision || el.confirmation.value !== decision.action) return;
  const run = generation;
  const snapshot = decision;
  setBusy(true);
  try {
    const result = await request("/v1/decide", {request_id:snapshot.request_id,args_sha256:snapshot.args_sha256,policy_sha256:snapshot.policy_sha256,decision:snapshot.action});
    if (run !== generation) return;
    const expected = snapshot.action === "approve" ? "available" : "rejected";
    if (result.state !== expected) throw new Error("Decision response was not definitive.");
    el["decision-dialog"].close();
    requests = requests.filter(r => r.request_id !== snapshot.request_id);
    chosen = requests[0]?.request_id || null;
    notice(snapshot.action === "approve" ? "Approved. No tool was executed by this console." : "Request rejected.");
  } catch (error) {
    if (run !== generation) return;
    el["decision-dialog"].close();
    if (error.status === 401) lock();
    notice(error.message + " Decision not confirmed; refresh and check the agent's status before retrying.", true);
  } finally { if (run === generation) setBusy(false); }
});
