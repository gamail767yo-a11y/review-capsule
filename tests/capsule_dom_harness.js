/* Runs the production script in a deterministic minimal DOM, not a browser. */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const data=fs.readFileSync(process.argv[2],"utf8"),script=fs.readFileSync(process.argv[3],"utf8"),m=JSON.parse(data);
let focused=null;
class Node{
 constructor(tag){this.tag=tag;this.children=[];this.listeners={};this.attrs={};this.style={};this.dataset={};this.classList={toggle:()=>{}};this.value="";this.disabled=false;this._text="";}
 set textContent(x){this.children=[];this._text=String(x);}
 get textContent(){return this._text+this.children.map(x=>x.textContent).join("");}
 append(...xs){this.children.push(...xs);}
 replaceChildren(...xs){this.children=xs;this._text="";}
 setAttribute(k,v){this.attrs[k]=v;}
 addEventListener(k,v){this.listeners[k]=v;}
 focus(){focused=this;}
 scrollIntoView(){}
 click(){if(!this.disabled&&this.listeners.click)this.listeners.click();}
 querySelector(){return connectionIcon;}
}
const ids={};
for(const x of ["capsule-model","capsule-alias","source-alias","capsule-select","capsule-select-label","connection","connection-title","connection-detail","last-snapshot","snapshot-age","verified-count","verified-caption","verified-bytes","expected-bytes","meter-fill","meter-partial","meter-legend","output-count","output-list","filter-note","viewer"])ids[x]=new Node("div");
ids["capsule-model"].textContent=data;
const connectionIcon=new Node("span"),filters=["all","verified","incomplete","unsupported"].map(f=>{const b=new Node("button");b.dataset.filter=f;return b;});
const document={getElementById:k=>ids[k],createElement:t=>new Node(t),querySelectorAll:q=>q==="[data-filter]"?filters:[]};
vm.runInNewContext(script,{document,window:{matchMedia:()=>({matches:true})},JSON,Set,Map,String,Number,Math});
const recursive=(x,p)=>x.children.flatMap(c=>[...(p(c)?[c]:[]),...recursive(c,p)]);
const find=(x,p)=>recursive(x,p)[0];
const button=(x,label)=>find(x,y=>y.tag==="button"&&y.textContent.includes(label));
const stale=m.capsules.find(c=>c.state==="stale"||c.link_state==="disconnected");
assert(stale);
assert(ids["capsule-alias"].textContent===stale.capsule_alias);
assert.match(ids["connection-title"].textContent,/interrupted|stale|Resync/);
assert(ids["snapshot-age"].textContent.includes("no timestamp"));
assert(ids["source-alias"].textContent.includes(stale.source_alias));
assert.equal(ids["output-list"].children.length,stale.artifacts.length);
assert.equal(ids["capsule-model"].textContent,data);
assert(button(ids.viewer,"Open original unavailable").disabled);
assert(!find(ids.viewer,x=>x.tag==="img"));
const fully=m.capsules.find(c=>c.state==="verified");
assert(fully);
ids["capsule-select"].value=fully.capsule_alias;ids["capsule-select"].listeners.change({target:ids["capsule-select"]});
assert.equal(ids["last-snapshot"].textContent,fully.manifest_alias);
assert(ids["verified-count"].textContent.includes(fully.artifact_count+" / "+fully.artifact_count));
assert(ids.viewer.textContent.includes("Content preview unavailable"));
assert(ids.viewer.textContent.includes("not content-safety verification"));
filters[2].click();
assert(ids["output-list"].textContent.includes("No selected artifacts"));
assert(ids["filter-note"].textContent.includes("outside this filter"));
filters[0].click();
ids["output-list"].children[0].click();
assert.equal(focused,ids.viewer);
button(ids.viewer,"Back to selected outputs").click();
assert.equal(focused,ids["output-list"].children[0]);
ids["capsule-select"].value=stale.capsule_alias;ids["capsule-select"].listeners.change({target:ids["capsule-select"]});
assert.equal(ids["last-snapshot"].textContent,"Full verification not recorded");
const doc=stale.artifacts.find(a=>a.media_type==="application/pdf");
if(doc){
 filters[3].click();
 assert(ids["output-list"].textContent.includes("PDF document"));
 const row=ids["output-list"].children.find(b=>b.textContent.includes(doc.artifact_alias));assert(row);
 row.click();
 assert(ids.viewer.textContent.includes("Document renderer unavailable"));
 assert(ids.viewer.textContent.includes("metadata-only"));
 assert(!find(ids.viewer,x=>x.tag==="img"));
 assert(button(ids.viewer,"Open original unavailable").disabled);
}
if(process.argv[4]==="pdf-required")assert(doc);
console.log("DOM PASS: interrupted/stale default, source aliases, exact counters, complete vs partial, last verified manifest, filters/pinned selection, focus/back, no content or actions.");
