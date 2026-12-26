#!/usr/bin/env node
import {readFile} from "node:fs/promises";
import {createServer} from "node:http";
import {Readable} from "node:stream";
import worker,{invoke,VERSION} from "../src/workbench.mjs";

const [command,...args]=process.argv.slice(2);
const usage="Usage: workbench baseline | summary FILE | compare BEFORE AFTER | digest TEXT_FILE | review CASE_FILE | serve [PORT]";
const readJSON=async(path)=>JSON.parse(await readFile(path,"utf8"));
try {
  let result;
  if(command==="--version"&&args.length===0) result={version:VERSION};
  else if(command==="baseline"&&args.length===0) result=await invoke("osint_baseline");
  else if(command==="summary"&&args.length===1) result=await invoke("osint_catalog_summary",{catalog:await readJSON(args[0])});
  else if(command==="compare"&&args.length===2){
    const [before,after]=await Promise.all(args.map(readJSON));
    result=await invoke("osint_catalog_compare",{before,after});
  }else if(command==="digest"&&args.length===1) result=await invoke("osint_capture_digest",{text:new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(await readFile(args[0]))});
  else if(command==="review"&&args.length===1) result=await invoke("osint_case_review",await readJSON(args[0]));
  else if(command==="serve"&&args.length<=1){
    const port=Number(args[0]??8765);
    if(!Number.isInteger(port)||port<1||port>65535) throw new Error("Invalid port.");
    const server=createServer(async(req,res)=>{
      try{
        const method=req.method??"GET";
        const incoming=new URL("http://127.0.0.1:"+port+req.url);
        if(!["127.0.0.1:"+port,"localhost:"+port].includes(req.headers.host)){
          res.writeHead(421).end();
          return;
        }
        // Browser requests carrying Origin must originate from this local service.
        if(req.headers.origin&&![incoming.origin,"http://localhost:"+port].includes(req.headers.origin)){
          res.writeHead(403).end();
          return;
        }
        const headers=new Headers();
        for(const [key,value] of Object.entries(req.headers)){
          if(typeof value==="string") headers.set(key,value);
          else if(Array.isArray(value)) for(const item of value) headers.append(key,item);
        }
        const options={method,headers};
        if(!["GET","HEAD"].includes(method)){
          options.body=Readable.toWeb(req);
          options.duplex="half";
        }
        const response=await worker.fetch(new Request(incoming,options));
        res.writeHead(response.status,Object.fromEntries(response.headers));
        if(response.body) Readable.fromWeb(response.body).pipe(res);
        else res.end();
      }catch{
        if(!res.headersSent) res.writeHead(400);
        res.end("Invalid request.");
      }
    });
    server.on("error",error=>{console.error(error.message);process.exitCode=1;});
    server.listen(port,"127.0.0.1",()=>console.log("http://127.0.0.1:"+port+"/"));
  }else throw new Error(usage);
  if(result!==undefined) console.log(JSON.stringify(result,null,2));
}catch(error){
 console.error(error.message);
 process.exitCode=1;
}
