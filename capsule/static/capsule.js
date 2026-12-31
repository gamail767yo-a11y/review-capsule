"use strict";
(() => {
 const model=JSON.parse(document.getElementById("capsule-model").textContent);
 const $=id=>document.getElementById(id);
 const el=(tag,cls,text)=>{
   const e=document.createElement(tag);if(cls)e.className=cls;
   if(text!==undefined&&text!==null)e.textContent=String(text);return e;
 };
 const button=(text,cls="outline")=>{const b=el("button",cls,text);b.type="button";return b;};
 const makeGlyph=(type,cls)=>el("div",cls,type);
 const kb=n=>n<1024?n+" B":n<1024*1024?Number((n/1024).toFixed(1))+" KiB":n<1024**3?Number((n/1024**2).toFixed(1))+" MiB":Number((n/1024**3).toFixed(1))+" GiB";
 // The allowlisted public media classes provide badges only. No parser or
 // content rendering is connected, including for PNG/JPEG fixtures.
 const mediaTypes={
  "image/png":{name:"PNG image",glyph:"PNG",unsupported:false},
  "image/jpeg":{name:"JPEG image",glyph:"JPG",unsupported:false},
  "application/pdf":{name:"PDF document",glyph:"PDF",unsupported:true},
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document":{name:"Word document",glyph:"DOCX",unsupported:true},
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":{name:"Excel workbook",glyph:"XLSX",unsupported:true},
  "application/vnd.openxmlformats-officedocument.presentationml.presentation":{name:"PowerPoint deck",glyph:"PPTX",unsupported:true},
  "application/msword":{name:"Word document",glyph:"DOC",unsupported:true},
  "application/vnd.ms-excel":{name:"Excel workbook",glyph:"XLS",unsupported:true},
  "application/vnd.ms-powerpoint":{name:"PowerPoint deck",glyph:"PPT",unsupported:true},
  "text/plain":{name:"Text artifact",glyph:"TXT",unsupported:false},
  "text/markdown":{name:"Markdown artifact",glyph:"MD",unsupported:false},
  "application/octet-stream":{name:"Binary artifact",glyph:"BIN",unsupported:false},
  "unknown":{name:"Unknown artifact type",glyph:"FILE",unsupported:false}
 };
 const media=t=>mediaTypes[t.media_type]||mediaTypes.unknown;
 const typeLabel=t=>media(t).name;
 const statusLabels={selected:"Selected",partial:"Partial",verified:"Verified"};
 const linkLabels={
  disconnected:["Connection interrupted","Record says disconnected; stored integrity records remain readable. No reconnect or delivery is available here."],
  stale:["Snapshot marked stale","Current remote state is unknown. Previously recorded verification is retained; no fresh connection is established."],
  resync_required:["Resync required","The source needs reconciliation before freshness can be established. This static view cannot resync."],
  connecting:["Connection not established","Record says connecting; no current source reachability is confirmed."],
  connected:["Connected in fixture record","This is a recorded synthetic connection state, not a live link or delivery confirmation."],
  unknown:["Connection state unknown","No current source reachability or transfer is established."]
 };
 const byAttention=c=>c.state==="stale"||["disconnected","stale","resync_required"].includes(c.link_state)?0:c.state==="partial"?1:2;
 const defaultCapsule=[...model.capsules].sort((a,b)=>byAttention(a)-byAttention(b))[0]||null;
 let current=defaultCapsule,selected=current?.artifacts[0]||null,filter="all",rowsById=new Map();
 const filters=[...document.querySelectorAll("[data-filter]")];
 for(const c of model.capsules){
  const opt=el("option","",c.capsule_alias+" · "+c.state);opt.value=c.capsule_alias;$("capsule-select").append(opt);
 }
 if(model.capsules.length>1){
  $("capsule-select").hidden=false;$("capsule-select-label").hidden=false;
  $("capsule-select").value=current.capsule_alias;
 }
 function renderHeader(){
  const c=current,connection=$("connection"),icon=connection.querySelector(".connection-icon");
  if(!c){
   $("capsule-alias").textContent="No selected capsule";$("source-alias").textContent="Source unknown";
   $("connection-title").textContent="Connection state unknown";$("connection-detail").textContent="No selected artifact snapshot was attached.";
   $("last-snapshot").textContent="Not recorded";$("snapshot-age").textContent="No current remote check";
   $("verified-count").textContent="No selected outputs";$("verified-caption").textContent="No verification record supplied.";
   $("verified-bytes").textContent="Unknown";$("expected-bytes").textContent="Unknown";
   $("meter-fill").style.width="0%";$("meter-partial").style.width="0%";$("meter-legend").replaceChildren();
   return;
  }
  $("capsule-alias").textContent=c.capsule_alias;
  $("source-alias").textContent="Source "+c.source_alias;
  const [title,detail]=linkLabels[c.link_state]||linkLabels.unknown;
  $("connection-title").textContent=title;$("connection-detail").textContent=detail;
  connection.classList.toggle("clean",c.link_state==="connected"&&c.state!=="stale");
  icon.textContent=c.link_state==="connected"&&c.state!=="stale"?"i":"!";
  const complete=c.artifacts.filter(t=>t.integrity_state==="verified");
  const allVerified=c.artifact_count>0&&complete.length===c.artifact_count&&c.verified_bytes===c.size_bytes;
  $("last-snapshot").textContent=allVerified?c.manifest_alias:"Full verification not recorded";
  $("snapshot-age").textContent=(c.generation===null?"Generation unknown":"Generation "+c.generation)+" · recorded "+(c.transport||"unknown transport")+" · sequence "+model.sequence+" · no timestamp";
  $("verified-count").textContent=complete.length+" / "+c.artifact_count+" artifacts fully verified";
  const partialCount=c.artifacts.filter(t=>t.integrity_state==="partial").length;
  $("verified-caption").textContent=partialCount+" partially verified · manifest "+(c.state==="stale"?"marked stale":c.state)+" · not a safe-rendering guarantee";
  // Only stored verified chunk bytes are reported; never invent network bytes.
  const completeBytes=complete.reduce((n,t)=>n+t.size_bytes,0);
  const partialBytes=c.verified_bytes-completeBytes;
  $("verified-bytes").textContent=kb(c.verified_bytes)+" verified chunks";
  $("expected-bytes").textContent=kb(c.size_bytes)+" selected total";
  $("meter-fill").style.width=(c.size_bytes===0?"0":100*completeBytes/c.size_bytes)+"%";
  $("meter-partial").style.width=(c.size_bytes===0?"0":100*partialBytes/c.size_bytes)+"%";
  const legend=$("meter-legend");legend.replaceChildren();
  for(const [cls,label,n] of [["verified","Complete artifacts",completeBytes],["partial","Incomplete artifacts · verified chunks",partialBytes],["","Not verified",c.size_bytes-c.verified_bytes]]){
   const x=el("span","legend-piece");x.append(el("span","legend-dot "+cls),el("span","",label+" "+kb(n)));legend.append(x);
  }
 }
 function matches(t){
   return filter==="all"||filter==="verified"&&t.integrity_state==="verified"||
     filter==="incomplete"&&t.integrity_state!=="verified"||filter==="unsupported"&&media(t).unsupported;
 }
 function back(){
   const target=selected&&rowsById.get(selected.artifact_alias)||filters.find(x=>x.dataset.filter===filter)||filters[0];
   if(target){target.focus({preventScroll:true});target.scrollIntoView({block:"nearest",behavior:"auto"});}
 }
 function choose(t){
   selected=t;drawList();drawViewer();
   if(window.matchMedia("(max-width:960px)").matches){
    $("viewer").focus({preventScroll:true});$("viewer").scrollIntoView({block:"start",behavior:"auto"});
   }else{
    const row=rowsById.get(t.artifact_alias);if(row)row.focus({preventScroll:true});
   }
 }
 function drawList(){
  const rows=current?current.artifacts.filter(matches):[];
  $("output-count").textContent=rows.length+" / "+(current?.artifact_count||0)+" shown";
  $("filter-note").textContent=selected&&!matches(selected)?"Selected artifact is outside this filter. Detail remains pinned.":"";
  $("output-list").replaceChildren();rowsById=new Map();
  for(const t of rows){
    const b=button("","artifact-row");b.setAttribute("aria-pressed",String(selected===t));b.setAttribute("aria-controls","viewer");
    const mt=media(t),copy=el("div","artifact-copy");
    copy.append(el("strong","",typeLabel(t)),el("small","",t.artifact_alias),el("small","",kb(t.verified_bytes)+" / "+kb(t.size_bytes)+" verified"));
    copy.append(el("small","preview-flag",mt.unsupported?"Metadata only · unsupported renderer":"Metadata only · no content preview"));
    if(t.state==="stale")copy.append(el("small","","Recorded state stale"));
    const pill=el("span","status "+t.integrity_state,statusLabels[t.integrity_state]||"Unknown");
    b.append(makeGlyph(mt.glyph,"thumb"+(mt.unsupported?" unsupported":"")),copy,pill);
    rowsById.set(t.artifact_alias,b);b.addEventListener("click",()=>choose(t));$("output-list").append(b);
  }
  if(!rows.length)$("output-list").append(el("p","empty","No selected artifacts match this filter."));
 }
 function field(label,value,mono=false){
   const box=el("div","meta-item");box.append(el("small","",label),el("strong",mono?"mono":"",value===null?"Unknown":value));return box;
 }
 function drawViewer(){
  const pane=$("viewer");pane.replaceChildren();
  if(!selected||!current){pane.append(el("p","empty","No selected artifact to review."));return;}
  const t=selected,mt=media(t),buttonBack=button("← Back to selected outputs");
  buttonBack.addEventListener("click",back);
  pane.append(buttonBack);
  const head=el("div","viewer-head"),copy=el("div","");
  copy.append(el("h2","",typeLabel(t)),el("p","alias",t.artifact_alias));
  head.append(copy,el("span","status "+t.integrity_state,statusLabels[t.integrity_state]||"Unknown"));pane.append(head);
  const stage=el("div","preview-stage"),empty=el("div","stage-empty");
  let name="Content preview unavailable",message="Selected metadata only. The actual artifact bytes are not embedded or rendered in this viewer.";
  if(mt.unsupported){
    name="Document renderer unavailable";
    message="PDF and Office artifacts are metadata-only. This viewer does not parse, execute or display their content.";
    if(t.integrity_state!=="verified")message+=" Complete artifact integrity is also unverified.";
  }else if(t.integrity_state!=="verified"){
    name="Incomplete artifact";
    message="A complete artifact verification is not recorded, even if individual chunks verified. No partial rendering is shown.";
  }
  empty.append(makeGlyph(mt.glyph,"stage-glyph"),el("h3","",name),el("p","",message));stage.append(empty);pane.append(stage);
  pane.append(el("p","caption","Declared file type glyph only · no generated thumbnail, screenshot or document rendering."));
  pane.append(el("h3","evidence-title","Recorded integrity"));
  const grid=el("div","meta-grid");
  grid.append(field("Source alias",current.source_alias,true),field("Capsule alias",current.capsule_alias,true),
    field("Artifact alias",t.artifact_alias,true),field("Integrity status",statusLabels[t.integrity_state]||"Unknown"),
    field("Verified chunk bytes",kb(t.verified_bytes)),field("Selected size",kb(t.size_bytes)),
    field("Received chunks",t.received_chunks+" / "+t.chunk_count),field("Recorded state",t.state));
  pane.append(grid);
  let note=t.integrity_state==="verified"?"Recorded size and SHA/chunk integrity matched the selected fixture. This is not content-safety verification or proof that the source is live.":"Complete artifact verification is not recorded. Verified chunks alone do not prove the selected full artifact.";
  if(current.state==="stale"||t.state==="stale"||current.link_state==="stale")note+=" Stale snapshot; remote freshness remains unknown.";
  pane.append(el("p","note",note));
  const actions=el("div","actions"),locked=button("Open original unavailable");
  locked.disabled=true;actions.append(locked,el("span","tiny","No download, transfer, remote action or external viewer connected."));pane.append(actions);
 }
 for(const b of filters)b.addEventListener("click",()=>{
   filter=b.dataset.filter;for(const x of filters)x.setAttribute("aria-pressed",String(x.dataset.filter===filter));drawList();
 });
 $("capsule-select").addEventListener("change",e=>{
  const c=model.capsules.find(x=>x.capsule_alias===e.target.value);if(!c)return;
  current=c;selected=c.artifacts[0]||null;filter="all";
  for(const f of filters)f.setAttribute("aria-pressed",String(f.dataset.filter==="all"));
  renderHeader();drawList();drawViewer();
 });
 renderHeader();drawList();drawViewer();
})();
