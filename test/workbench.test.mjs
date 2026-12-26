import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import worker,{invoke} from "../src/workbench.mjs";
const origin="https://example.org";
const root=(names)=>({name:"root",children:[{name:"maps",children:names.map(name=>({name,url:origin+"/"+name}))}]});
const send=(path,body)=>worker.fetch(new Request(origin+path,{method:"POST",body:JSON.stringify(body)}));
const call=(method,params)=>send("/mcp",{jsonrpc:"2.0",id:1,method,params});
test("site HTML, script and public contract",async()=>{
 const page=await worker.fetch(new Request(origin));
 assert.equal(page.status,200);
 assert.match(await page.text(),/Compare catalogues/);
 assert.match((await worker.fetch(new Request(origin+"/workbench.js"))).headers.get("content-type"),/javascript/);
 assert.equal((await worker.fetch(new Request(origin+"/missing"))).status,404);
});
test("MCP discover and six advertised tools",async()=>{
 assert.deepEqual((await (await call("server/discover")).json()).result.supportedVersions,["2026-07-28"]);
 assert.equal((await (await call("tools/list")).json()).result.tools.length,6);
 const reply=await (await call("tools/call",{name:"osint_baseline"})).json();
 assert.equal(JSON.parse(reply.result.content[0].text).resourceRows,1171);
});
test("catalogue reorder keeps content and detects shifted positions",async()=>{
 const r=await invoke("osint_catalog_compare",{before:root(["a","b"]),after:root(["b","a"])});
 assert.equal(r.resourceMultisetEquivalent,true);
 assert.equal(r.unchangedRowsWithShiftedPositions,2);
 const response=await send("/api/compare",{before:root(["a"]),after:root(["a","b"])});
 assert.equal((await response.json()).unpairedNewRows,1);
});
test("strict invalid input and UTF-8 digest",async()=>{
 assert.equal((await send("/api/compare",{before:{},after:root([])})).status,400);
 assert.equal((await invoke("osint_capture_digest",{text:"abc"})).sha256,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
 assert.equal((await invoke("osint_capture_digest",{text:"বাংলা"})).bytes,15);
 const failure=await (await call("tools/call",{name:"unknown"})).json();
 assert.equal(failure.result.isError,true);
});
test("claim evidence linkage",async()=>{
 const claims=[{id:"C1",statement:"Test",status:"VERIFIED",evidence_ids:["E1"]}];
 assert.equal((await invoke("osint_claim_matrix",{claims,evidence:[{id:"E1"}]})).valid,true);
 assert.equal((await invoke("osint_claim_matrix",{claims,evidence:[]})).valid,false);
});
test("historical delta matches independently verified Python result",{skip:!process.env.OSINT_FIXTURE_DIR},async()=>{
 const workspace=process.env.OSINT_FIXTURE_DIR+"/";
 const before=JSON.parse(await readFile(workspace+"historical.json","utf8"));
 const after=JSON.parse(await readFile(workspace+"pinned.json","utf8"));
 const r=await invoke("osint_catalog_compare",{before,after});
 assert.deepEqual([r.unchangedRows,r.unchangedRowsWithShiftedPositions,r.metadataUpdates,r.unpairedOldRows,r.unpairedNewRows],[1064,29,79,24,28]);
});

test("research case review prioritizes repairs and unresolved claims",async()=>{
 const claims=[{id:"C1",statement:"check me",status:"UNRESOLVED",evidence_ids:[]},{id:"C2",statement:"bad reference",status:"VERIFIED",evidence_ids:["missing"]}];
 const result=await invoke("osint_case_review",{objective:"Validate fixture",claims,evidence:[]});
 assert.equal(result.readiness,"repair_required");
 assert.deepEqual(result.next.map(x=>x.action),["repair_record","collect_evidence"]);
 const done=await invoke("osint_case_review",{objective:"Review",claims:[{id:"C1",statement:"fixture",status:"VERIFIED",evidence_ids:["E"]}],evidence:[{id:"E"}]});
 assert.equal(done.readiness,"ready_for_human_review");
});
test("protocol negotiation and no response to notification",async()=>{
 const unsupported=await (await call("initialize",{protocolVersion:"unknown"})).json();
 assert.equal(unsupported.result.protocolVersion,"2025-06-18");
 assert.equal(unsupported.result.serverInfo.version,"2.0.0");
 const valid=await (await call("initialize",{protocolVersion:"2026-07-28"})).json();
 assert.equal(valid.result.protocolVersion,"2026-07-28");
 assert.equal((await send("/mcp",{jsonrpc:"2.0",method:"notifications/initialized"})).status,202);
});
test("bad data is rejected without stopping later work",async()=>{
 const invalid=await (await send("/mcp",{jsonrpc:"2.0",id:{bad:true},method:"ping"})).json();
 assert.equal(invalid.id,null);
 assert.equal(invalid.error.code,-32600);
 const claims=[{id:"C",statement:"fixture",status:"VERIFIED",evidence_ids:["E","E"]}];
 assert.equal((await invoke("osint_claim_matrix",{claims,evidence:[{id:"E"}]})).valid,false);
 const health=await worker.fetch(new Request(origin+"/health"));
 assert.deepEqual(await health.json(),{status:"ok",version:"2.0.0"});
});
test("UTF-8 text with BOM retains its bytes in the CLI",async()=>{
 const {mkdtemp,writeFile,rm}=await import("node:fs/promises");
 const {tmpdir}=await import("node:os");
 const {join}=await import("node:path");
 const {execFile}=await import("node:child_process");
 const {promisify}=await import("node:util");
 const folder=await mkdtemp(join(tmpdir(),"workbench-test-"));
 try{
   const file=join(folder,"text.txt");
   await writeFile(file,Buffer.from([0xef,0xbb,0xbf,0x61]));
   const result=await promisify(execFile)(process.execPath,["bin/workbench.mjs","digest",file]);
   assert.equal(JSON.parse(result.stdout).bytes,4);
 }finally{await rm(folder,{recursive:true,force:true});}
});
