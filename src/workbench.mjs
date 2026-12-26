export const VERSION = "2.0.0";
const baseline = Object.freeze({
  project: "OSINT Framework",
  commit: "08720d5b594cb7513d7ec81f8e70c400375a85fc",
  catalogSha256: "95f50882467216d676d348e375e718430bbd06f38e851f34b693dff9f126c6bc",
  captured: "2026-12-26",
  categories: 33,
  resourceRows: 1171,
  branches: ["Catalogue and provider walkthrough", "Homepage bytes and offline frontend", "Git, GitHub HTML and attached ZIP"],
});
const string = {type:"string"};
const SUPPORTED_PROTOCOLS = ["2026-07-28", "2025-06-18"];
const object = {type:"object"};
const array = {type:"array",items:object};
const schema = (properties,required=[])=>({type:"object",properties,required,additionalProperties:false});
const definitions = [
  {name:"osint_baseline",description:"Return the verified OSINT Framework baseline and catalogue digest.",inputSchema:schema({})},
  {name:"osint_catalog_summary",description:"Summarize a caller-supplied catalogue JSON tree. No URLs are visited.",inputSchema:schema({catalog:object},["catalog"])},
  {name:"osint_catalog_compare",description:"Compare resource identities, metadata and numeric position in two supplied catalogue trees.",inputSchema:schema({before:object,after:object},["before","after"])},
  {name:"osint_capture_digest",description:"Calculate the UTF-8 SHA-256 digest and byte count of supplied text.",inputSchema:schema({text:string},["text"])},
  {name:"osint_case_review",description:"Review claim evidence and return a resumable research queue from caller-supplied records. Does not fetch or certify sources.",inputSchema:schema({objective:string,claims:array,evidence:array},["objective","claims","evidence"])},
  {name:"osint_claim_matrix",description:"Validate claim statuses and evidence references in a supplied research matrix.",inputSchema:schema({claims:array,evidence:array},["claims","evidence"])},
];
const MAX_BODY = 6 * 1024 * 1024;
const encoder = new TextEncoder();
const json = (value,status=200)=>Response.json(value,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
const stable = (v)=>Array.isArray(v)?v.map(stable):v!==null&&typeof v==="object"?
  Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,n])=>[k,stable(n)])):v;
const canonical = (v)=>JSON.stringify(stable(v));
const identity = (r)=>JSON.stringify([r.path,r.node.name,r.node.url]);
const signature = (r)=>canonical([r.path,r.node]);
function groups(rows,key){
  const out=new Map();
  for(const row of rows){
    const k=key(row);
    if(!out.has(k)) out.set(k,[]);
    out.get(k).push(row);
  }
  return out;
}
function rowsFrom(tree){
  const rows=[];
  let visited=0;
  function walk(node,path=[],position=[],depth=0){
    if(depth>40||++visited>25000) throw new Error("Catalogue exceeds node or depth limit.");
    if(!node||typeof node!=="object"||Array.isArray(node)||typeof node.name!=="string"||!node.name) throw new Error("Every catalogue node requires a nonempty name.");
    if("url" in node){
      if(typeof node.url!=="string"||!node.url) throw new Error("Resource URL must be a nonempty string.");
      rows.push({node,path:path.slice(1),position:position.join("/")});
    }
    if("children" in node){
      if(!Array.isArray(node.children)) throw new Error("children must be an array.");
      node.children.forEach((child,index)=>walk(child,[...path,node.name],[...position,index],depth+1));
    }
  }
  walk(tree);
  return rows;
}
function stats(tree,rows){
  const urls=groups(rows,r=>r.node.url);
  const label=(name)=>["T","D","R","M"].reduce((value,marker)=>value.replace(" ("+marker+")",""),name);
  const labels=groups(rows,r=>label(r.node.name));
  return {categories:tree.children?.length??0,resourceRows:rows.length,uniqueUrls:urls.size,
    duplicateUrlGroups:[...urls.values()].filter(g=>g.length>1).length,
    sharedLabels:[...labels.values()].filter(g=>g.length>1).length,
    sharedLabelsWithDifferentUrls:[...labels.values()].filter(g=>new Set(g.map(r=>r.node.url)).size>1).length};
}
function difference(a,b){
  const available=new Map([...groups(b,signature)].map(([key,list])=>[key,list.length]));
  return a.filter(row=>{
    const key=signature(row),count=available.get(key)||0;
    if(count===0) return true;
    available.set(key,count-1);
    return false;
  });
}
function compare(before,after){
  const a=rowsFrom(before),b=rowsFrom(after);
  const ar=difference(a,b),br=difference(b,a);
  const aIdentity=groups(a,identity),bIdentity=groups(b,identity);
  const keys=new Set(br.map(identity));
  const paired=ar.filter(row=>{
    const key=identity(row);
    return keys.has(key)&&aIdentity.get(key)?.length===1&&bIdentity.get(key)?.length===1;
  });
  const as=groups(a,signature),bs=groups(b,signature);
  let shifted=0;
  for(const [key,left] of as){
    const right=bs.get(key);
    if(left.length===1&&right?.length===1&&left[0].position!==right[0].position) shifted++;
  }
  return {before:stats(before,a),after:stats(after,b),resourceMultisetEquivalent:ar.length===0&&br.length===0,
    unchangedRows:a.length-ar.length,unchangedRowsWithShiftedPositions:shifted,
    metadataUpdates:paired.length,unpairedOldRows:ar.length-paired.length,unpairedNewRows:br.length-paired.length};
}
function claimMatrix(claims,evidence){
  if(!Array.isArray(claims)||!Array.isArray(evidence)) throw new Error("Provide claims and evidence arrays.");
  if(claims.length>5000||evidence.length>10000) throw new Error("Claim or evidence count exceeds the limit.");
  const ids=(items)=>{
    const unique=new Set();
    for(const item of items){
      if(typeof item?.id!=="string"||!item.id.trim()||unique.has(item.id)) throw new Error("Every ID must be a unique nonempty string.");
      unique.add(item.id);
    }
    return unique;
  };
  ids(claims);
  const evidenceIds=ids(evidence);
  const statuses=new Set(["VERIFIED","SUPPORTED","CONTRADICTED","DISPUTED","UNRESOLVED","BLOCKED"]);
  const errors=[];
  for(const claim of claims){
    if(!statuses.has(claim.status)) errors.push({id:claim.id,issue:"Unknown claim status."});
    if(typeof claim.statement!=="string"||!claim.statement.trim()) errors.push({id:claim.id,issue:"Missing claim statement."});
    const refs=claim.evidence_ids;
    if(!Array.isArray(refs)||refs.some(id=>!evidenceIds.has(id))||new Set(refs).size!==refs.length) errors.push({id:claim.id,issue:"Invalid or duplicate evidence references."});
    if(claim.status==="VERIFIED"&&!claim.evidence_ids?.length) errors.push({id:claim.id,issue:"A verified label needs an evidence reference."});
  }
  return {valid:!errors.length,claims:claims.length,evidence:evidence.length,errors,verification:"structure-only"};
}
function caseReview(objective,claims,evidence){
  if(typeof objective!=="string"||!objective.trim()||objective.length>10000) throw new Error("Provide a nonempty objective of up to 10000 characters.");
  const validation=claimMatrix(claims,evidence);
  const repairs=new Set(validation.errors.map(error=>error.id));
  const next=[];
  const outcomes=new Map([
    ["UNRESOLVED","collect_evidence"],["SUPPORTED","corroborate"],["DISPUTED","reconcile_sources"],["BLOCKED","resolve_blocker"],
  ]);
  const statuses=Object.create(null);
  for(const claim of claims){
    const status=outcomes.has(claim.status)||["VERIFIED","CONTRADICTED"].includes(claim.status)?claim.status:"INVALID";
    statuses[status]=(statuses[status]||0)+1;
    const action=repairs.has(claim.id)?"repair_record":outcomes.get(status);
    if(action) next.push({claim_id:claim.id,action});
  }
  const order=["repair_record","reconcile_sources","corroborate","collect_evidence","resolve_blocker"];
  next.sort((a,b)=>order.indexOf(a.action)-order.indexOf(b.action));
  return {objective,readiness:!validation.valid?"repair_required":next.length?"review_pending":"ready_for_human_review",statuses,next,validation};
}
export async function invoke(name,args={}){
  if(!args||typeof args!=="object"||Array.isArray(args)) throw new Error("Tool arguments must be an object.");
  switch(name){
    case "osint_baseline":return baseline;
    case "osint_catalog_summary":return stats(args.catalog,rowsFrom(args.catalog));
    case "osint_catalog_compare":return compare(args.before,args.after);
    case "osint_capture_digest":{
      if(typeof args.text!=="string") throw new Error("text must be a string.");
      const bytes=encoder.encode(args.text);
      const hash=await crypto.subtle.digest("SHA-256",bytes);
      return {encoding:"UTF-8",bytes:bytes.length,sha256:Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,"0")).join("")};
    }
    case "osint_case_review":return caseReview(args.objective,args.claims,args.evidence);
    case "osint_claim_matrix":return claimMatrix(args.claims,args.evidence);
    default:throw new Error("Unknown tool.");
  }
}
async function input(request){
  const reader=request.body?.getReader();
  if(!reader) throw new Error("Expected a JSON body.");
  let count=0;
  const decoder=new TextDecoder("utf-8",{fatal:true});
  const chunks=[];
  while(true){
    const {done,value}=await reader.read();
    if(done) break;
    count+=value.length;
    if(count>MAX_BODY){
      await reader.cancel();
      throw new Error("JSON body exceeds 6 MiB.");
    }
    chunks.push(decoder.decode(value,{stream:true}));
  }
  chunks.push(decoder.decode());
  return JSON.parse(chunks.join(""));
}
function rpc(id,result,error){
  return json({jsonrpc:"2.0",id:id??null,...(error?{error}:{result})});
}
async function mcp(request){
  let body;
  try{body=await input(request);}catch{return rpc(null,null,{code:-32700,message:"Invalid or oversized JSON request."});}
  if(body?.jsonrpc!=="2.0"||typeof body.method!=="string"||
     ("id" in body&&body.id!==null&&typeof body.id!=="string"&&!Number.isSafeInteger(body.id))) return rpc(null,null,{code:-32600,message:"Invalid request."});
  if(body.method.startsWith("notifications/")&&!("id" in body)) return new Response(null,{status:202});
  if(body.method==="server/discover") return rpc(body.id,{supportedVersions:["2026-07-28"],capabilities:{tools:{}}});
  if(body.method==="initialize") return rpc(body.id,{protocolVersion:SUPPORTED_PROTOCOLS.includes(body.params?.protocolVersion)?body.params.protocolVersion:SUPPORTED_PROTOCOLS.at(-1),capabilities:{tools:{}},serverInfo:{name:"osint-evidence-workbench",version:VERSION}});
  if(body.method==="ping") return rpc(body.id,{});
  if(body.method==="tools/list") return rpc(body.id,{tools:definitions});
  if(body.method!=="tools/call") return rpc(body.id,null,{code:-32601,message:"Method not found."});
  try{
    const result=await invoke(body.params?.name,body.params?.arguments);
    return rpc(body.id,{content:[{type:"text",text:JSON.stringify(result)}]});
  }catch(error){return rpc(body.id,{isError:true,content:[{type:"text",text:error.message}]});}
}
const page=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>OSINT Evidence Workbench</title>
<style>body{margin:0;background:#111e28;color:#edf5fa;font:1rem/1.55 system-ui}main{margin:8vh auto;max-width:48rem;padding:0 1.25rem}h1{font-size:clamp(2rem,6vw,3.5rem);line-height:1.05}section{border:1px solid #456275;padding:1.35rem;background:#172b38;border-radius:.8rem}label{display:block;margin:.9rem 0}input,button{font:inherit}button{padding:.55rem .9rem;color:#102533;background:#9be2e0;border:0;border-radius:.35rem;font-weight:700}button:disabled{opacity:.6}pre{white-space:pre-wrap;overflow-wrap:anywhere}code{overflow-wrap:anywhere}</style>
<main><h1>OSINT Evidence Workbench</h1><p>Compare two catalogue snapshots or use the plugin in ChatGPT to verify evidence and organize claims.</p>
<section><h2>Compare catalogues</h2><form id="compare"><label>Baseline JSON <input id="before" type="file" required accept=".json,application/json"></label><label>New JSON <input id="after" type="file" required accept=".json,application/json"></label><button type="submit">Compare</button></form><button id="export" type="button" hidden>Download result</button><pre id="result" role="status" aria-live="polite"></pre></section>
<p>Reference commit <code>${baseline.commit}</code></p></main>
<script src="/workbench.js" defer></script></html>`;
const js=`const download=document.querySelector('#export');
let latest=null;
download.addEventListener('click',()=>{
 if(!latest) return;
 const url=URL.createObjectURL(new Blob([latest],{type:'application/json'}));
 const link=document.createElement('a');
 link.href=url; link.download='osint-catalogue-comparison.json'; link.click();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
});
document.querySelector('#compare').addEventListener('submit',async event=>{
event.preventDefault();
const output=document.querySelector('#result'), button=event.currentTarget.querySelector('button');
button.disabled=true; output.textContent='Comparing…'; download.hidden=true; latest=null;
try{
 const a=document.querySelector('#before').files[0], b=document.querySelector('#after').files[0];
 if(a.size+b.size>5*1024*1024) throw new Error('Choose JSON files with a combined size below 5 MiB.');
 const response=await fetch('/api/compare',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"before":'+await a.text()+',"after":'+await b.text()+'}'});
 const result=await response.json();
 if(!response.ok) throw new Error(result.error||'Comparison failed.');
 latest=JSON.stringify(result,null,2); output.textContent=latest; download.hidden=false;
}catch(error){output.textContent=error.message;}finally{button.disabled=false;}
});`;
export default {async fetch(request){
  const {pathname}=new URL(request.url);
  if(pathname==="/mcp"&&request.method==="POST") return mcp(request);
  if(pathname==="/health"&&request.method==="GET") return json({status:"ok",version:VERSION});
  if(pathname==="/api/compare"&&request.method==="POST"){
    try{return json(await invoke("osint_catalog_compare",await input(request)));}catch(error){return json({error:error.message},400);}
  }
  if(pathname==="/"&&request.method==="GET") return new Response(page,{headers:{"Content-Type":"text/html; charset=utf-8","Content-Security-Policy":"default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'; object-src 'none'; base-uri 'none'","X-Content-Type-Options":"nosniff"}});
  if(pathname==="/workbench.js"&&request.method==="GET") return new Response(js,{headers:{"Content-Type":"application/javascript; charset=utf-8","X-Content-Type-Options":"nosniff"}});
  return json({error:"Route not found."},404);
}};
