"use strict";
// No token persistence, HTML interpolation or external requests.
const byID = (id) => document.getElementById(id);
const el = Object.fromEntries(["locked","unlock-form","token","unlock","workspace","refresh","lock","queue","count","empty-detail","detail","tool","actor","expiry","target","state","arguments","request-id","args-hash","policy-hash","warning","approve","reject","notice","decision-dialog","decision-form","decision-title","decision-copy","confirmation-label","confirmation","cancel","confirm","workspace-title","workspace-description","workspace-eyebrow","approvals-tab","unknown-tab","approvals-panel","unknown-panel","unknown-count","unknown-queue","unknown-first","unknown-next","unknown-empty","unknown-detail","unknown-tool","unknown-actor","unknown-time","unknown-http","unknown-operation","unknown-grant","unknown-args","unknown-policy","receipt-panel","receipt-file","receipt-preview","receipt-name","receipt-json","receipt-evidence","receipt-error","reconcile","unknown-blocked"].map(id => [id, byID(id)]));
let token = "";
let requests = [];
let chosen = null;
let decision = null;
let busy = false;
let generation = 0;
let mode = "approvals";
let unknownPage = {operations:[]};
let unknownChosen = null;
let unknownAfter = 0;
let receiptRaw = "";
let receiptParsed = null;
let receiptGeneration = 0;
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
  el["approvals-tab"].disabled = value;
  el["unknown-tab"].disabled = value;
  renderQueue();
  renderDetail();
  renderUnknown();
}
function lock() {
  generation++;
  token = "";
  requests = [];
  chosen = null;
  decision = null;
  unknownPage = {operations:[]};
  unknownChosen = null;
  unknownAfter = 0;
  clearReceipt();
  setMode("approvals");
  el["decision-dialog"].close();
  el.confirmation.value = "";
  el.token.value = "";
  el.workspace.hidden = true;
  el.locked.hidden = false;
  setBusy(false);
  notice("");
  el.token.focus();
}
async function request(path, body, raw = false) {
  let response;
  try { response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + token, ...(body ? {"Content-Type":"application/json"} : {}) },
    body: body ? (raw ? body : JSON.stringify(body)) : undefined,
    credentials:"omit", cache:"no-store", redirect:"error", signal:AbortSignal.timeout(15000)
  }); } catch { throw new Error("No definitive gateway response."); }
  if (!response.ok) {
    const error = new Error(response.status === 401 ? "Operator token was not accepted." : response.status === 403 ? "Request denied. Refresh the inbox and check the current policy." : "Gateway unavailable. Check the gateway and request key.");
    error.status = response.status;
    throw error;
  }
  try { return await response.json(); } catch { throw new Error("Invalid gateway response."); }
}
function setMode(next) {
  mode = next;
  const approvals = mode === "approvals";
  el["approvals-panel"].hidden = !approvals;
  el["unknown-panel"].hidden = approvals;
  el["approvals-tab"].classList.toggle("active", approvals);
  el["unknown-tab"].classList.toggle("active", !approvals);
  el["approvals-tab"].setAttribute("aria-pressed", String(approvals));
  el["unknown-tab"].setAttribute("aria-pressed", String(!approvals));
  el["workspace-title"].textContent = approvals ? "Approval inbox" : "Unknown outcomes";
  el["workspace-eyebrow"].textContent=approvals?"Operator / Approvals":"Operator / Outcomes";
  el["workspace-description"].textContent = approvals ?
    "Review exact requests, then approve or reject them individually." :
    "Inspect unresolved dispatch attempts and independently obtained target receipts.";
}
function clearReceipt(resetInput=true) {
  receiptGeneration++;
  receiptRaw = "";
  receiptParsed = null;
  if(resetInput) el["receipt-file"].value = "";
  el["receipt-json"].textContent = "";
  el["receipt-name"].textContent = "";
  el["receipt-evidence"].textContent = "";
  el["receipt-preview"].hidden = true;
  el["receipt-error"].hidden = true;
  el["receipt-error"].textContent = "";
  el.reconcile.disabled = true;
}
function selectUnknown(seq) {
  unknownChosen = seq;
  clearReceipt();
  renderUnknown();
}
function renderUnknown() {
  const selected = unknownPage.operations.find(r => r.sequence === unknownChosen);
  el["unknown-queue"].replaceChildren();
  el["unknown-count"].textContent = String(unknownPage.operations.length);
  el["unknown-first"].hidden = unknownAfter === 0;
  el["unknown-first"].disabled = busy;
  el["unknown-next"].hidden = !unknownPage.next_after;
  el["unknown-next"].disabled = busy;
  if (!unknownPage.operations.length) {
    const empty=document.createElement("div");
    empty.className="empty";
    empty.textContent="No unresolved outcomes on this page.";
    el["unknown-queue"].append(empty);
  }
  for (const item of unknownPage.operations) {
    const button=document.createElement("button");
    button.type="button";
    button.className="request"+(item.sequence===unknownChosen?" selected":"");
    button.setAttribute("aria-pressed",String(item.sequence===unknownChosen));
    button.setAttribute("aria-label", item.tool+" unknown outcome, record "+item.sequence);
    button.disabled=busy;
    const top=document.createElement("div");top.className="request-title";
    const title=document.createElement("strong");title.textContent=item.tool;
    const id=document.createElement("span");id.className="request-key";id.textContent="#"+item.sequence;
    top.append(title,id);
    const actor=document.createElement("span");actor.className="blocked";
    actor.textContent=item.actor+" · "+(item.receipt_status==="required"?"Receipt required":item.receipt_status==="signer_revoked"?"Signer revoked":"No signer configured");
    const time=document.createElement("span");time.textContent=item.recorded_at_utc;
    button.append(top,actor,time);
    button.addEventListener("click",()=>selectUnknown(item.sequence));
    el["unknown-queue"].append(button);
  }
  el["unknown-detail"].hidden=!selected;
  el["unknown-empty"].hidden=!!selected;
  if(!selected){
    for(const id of ["unknown-tool","unknown-actor","unknown-time","unknown-http","unknown-operation","unknown-grant","unknown-args","unknown-policy"]) el[id].textContent="";
    el["receipt-panel"].hidden=true;
    el["unknown-blocked"].hidden=true;
    return;
  }
  el["unknown-tool"].textContent=selected.tool;
  el["unknown-actor"].textContent=selected.actor;
  el["unknown-time"].textContent=selected.recorded_at_utc;
  el["unknown-http"].textContent=selected.http_status || "No response status";
  el["unknown-operation"].textContent=selected.operation_id || "No receipt correlation configured";
  el["unknown-grant"].textContent=selected.grant_sha256;
  el["unknown-args"].textContent=selected.args_sha256;
  el["unknown-policy"].textContent=selected.policy_sha256;
  const can=selected.receipt_status==="required";
  el["receipt-panel"].hidden=!can;
  el["unknown-blocked"].hidden=can;
  el["unknown-blocked"].textContent=selected.receipt_status==="signer_revoked"?
    "The historical signer was revoked. Proofgate cannot accept a new reconciliation from that key. Investigate with the target separately.":
    "No signer was pinned for this reservation. Proofgate cannot reconcile it cryptographically. Investigate with the target separately.";
  el["receipt-file"].disabled=busy;
  el.reconcile.disabled=busy||!receiptRaw||!receiptParsed||!can;
}
async function refresh(after = 0, announce=false) {
  const run = generation;
  setBusy(true);
  notice("");
  try {
    if(mode==="approvals"){
      const values=await request("/v1/requests");
      if(run!==generation)return;
      if(!Array.isArray(values))throw new Error("Invalid inbox response.");
      requests=values;
      if(!requests.some(r=>r.request_id===chosen))chosen=requests[0]?.request_id||null;
    }else{
      const page=await request("/v1/unknowns?after="+after);
      if(run!==generation)return;
      if(!Array.isArray(page.operations))throw new Error("Invalid unknown outcomes response.");
      unknownPage=page;unknownAfter=after;
      if(!page.operations.some(r=>r.sequence===unknownChosen))unknownChosen=page.operations[0]?.sequence||null;
      clearReceipt();
    }
    if(announce) notice("View refreshed.");
  }catch(error){
    if(run!==generation)return;
    if(error.status===401)lock();
    if(mode==="approvals"&&error.status===503){
      requests=[];chosen=null;
      notice("Approval inbox unavailable. Check the request encryption key; unknown outcomes remain available.",true);
    }else notice(error.message,true);
  }finally{if(run===generation)setBusy(false);}
}
el["unlock-form"].addEventListener("submit",async event=>{
  event.preventDefault();
  if(busy)return;
  token=el.token.value;el.token.value="";
  const run=generation;setBusy(true);notice("");
  try {
    // Unlike the encrypted proposal inbox, this authenticated read remains
    // usable when an operator runs a gateway without a request key.
    const page=await request("/v1/unknowns");
    if(run!==generation)return;
    if(!Array.isArray(page.operations))throw new Error("Invalid operator response.");
    unknownPage=page;
    el.locked.hidden=true;el.workspace.hidden=false;
    setMode("approvals");
    await refresh();
  }catch(error){
    if(run!==generation)return;
    lock();notice(error.message,true);
  }finally{if(run===generation)setBusy(false);}
});
el.refresh.addEventListener("click",()=>{if(!busy)refresh(0,true);});
el.lock.addEventListener("click",lock);
el["approvals-tab"].addEventListener("click",()=>{if(!busy){setMode("approvals");refresh();}});
el["unknown-tab"].addEventListener("click",()=>{if(!busy){setMode("unknowns");refresh();}});
el["unknown-next"].addEventListener("click",()=>{if(!busy&&unknownPage.next_after)refresh(unknownPage.next_after);});
el["unknown-first"].addEventListener("click",()=>{if(!busy)refresh();});
el["receipt-file"].addEventListener("change",async()=>{
  const selected=unknownPage.operations.find(r=>r.sequence===unknownChosen);
  const file=el["receipt-file"].files[0];
  clearReceipt(false);
  const version=receiptGeneration;
  if(!selected||!file)return;
  try{
    if(file.size>32768)throw new Error("Receipt exceeds 32 KiB.");
    const raw=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());
    if(version!==receiptGeneration)return;
    const parsed=JSON.parse(raw);
    const s=parsed.statement;
    if(!s||typeof parsed.signature!=="string"||s.operation_id!==selected.operation_id||
       s.args_sha256!==selected.args_sha256||s.policy_sha256!==selected.policy_sha256||
       !["applied","not_applied"].includes(s.outcome)||typeof s.evidence_sha256!=="string"||!/^([a-f0-9]{64})$/.test(s.evidence_sha256)){
      throw new Error("Receipt does not match this historical reservation.");
    }
    receiptRaw=raw;receiptParsed=parsed;
    el["receipt-json"].textContent=raw;
    el["receipt-name"].textContent=file.name;
    el["receipt-evidence"].textContent="Target evidence SHA-256: "+s.evidence_sha256;
    el["receipt-preview"].hidden=false;
    el.reconcile.disabled=busy;
  }catch(error){
    if(version!==receiptGeneration)return;
    el["receipt-file"].value="";
    el["receipt-error"].textContent=error.message || "Invalid receipt file.";
    el["receipt-error"].hidden=false;
  }
});
el.reconcile.addEventListener("click",()=>{
  const selected=unknownPage.operations.find(r=>r.sequence===unknownChosen);
  if(busy||!selected||!receiptRaw||!receiptParsed||selected.receipt_status!=="required")return;
  decision={action:"reconcile",raw:receiptRaw,sequence:selected.sequence,outcome:receiptParsed.statement.outcome};
  el["decision-title"].textContent="Accept this signed receipt?";
  el["decision-copy"].textContent="The target claims "+decision.outcome+". Confirm only after checking the independently obtained evidence. This cannot dispatch the tool.";
  el["confirmation-label"].textContent='Type "reconcile" to confirm';
  el.confirmation.value="";el.confirm.disabled=true;
  el["decision-dialog"].showModal();el.confirmation.focus();
});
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
    if(snapshot.action==="reconcile"){
      const result=await request("/v1/reconcile",snapshot.raw,true);
      if(run!==generation)return;
      if(result.state!=="reconciled_"+snapshot.outcome)throw new Error("Reconciliation response was not definitive.");
      el["decision-dialog"].close();
      unknownPage.operations=unknownPage.operations.filter(r=>r.sequence!==snapshot.sequence);
      unknownChosen=unknownPage.operations[0]?.sequence||null;
      clearReceipt();
      notice("Signed statement accepted. No tool was executed by this console.");
    }else{
      const result = await request("/v1/decide", {request_id:snapshot.request_id,args_sha256:snapshot.args_sha256,policy_sha256:snapshot.policy_sha256,decision:snapshot.action});
      if (run !== generation) return;
      const expected = snapshot.action === "approve" ? "available" : "rejected";
      if (result.state !== expected) throw new Error("Decision response was not definitive.");
      el["decision-dialog"].close();
      requests = requests.filter(r => r.request_id !== snapshot.request_id);
      chosen = requests[0]?.request_id || null;
      notice(snapshot.action === "approve" ? "Approved. No tool was executed by this console." : "Request rejected.");
    }
  } catch (error) {
    if (run !== generation) return;
    el["decision-dialog"].close();
    if (error.status === 401) lock();
    notice(error.message + " Decision not confirmed; refresh and check the agent's status before retrying.", true);
  } finally { if (run === generation) setBusy(false); }
});
