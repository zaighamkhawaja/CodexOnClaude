import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { Bridge,buildArgs,runProcess,providerLimit } from './bridge.mjs';

const platformExe=process.platform==='win32'?'claude.exe':'claude';
const ok={code:0,reason:null,out:'{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}'};
const answer=(id,result='Evidence-based review.')=>({code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result,session_id:id})});
const req=(overrides={})=>({requestId:crypto.randomUUID(),project:'synthetic',scopeApproved:true,mode:'review',task:'Review this synthetic snippet.',...overrides});
function fixture(t,runner,maxWorkers=3){
  const sandbox=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'bridge-offline-'));
  t.after(()=>fs.rmSync(sandbox,{recursive:true,force:true}));
  const root=path.join(sandbox,'state');fs.mkdirSync(root);
  fs.writeFileSync(path.join(root,'config.json'),JSON.stringify({maxWorkers}));
  const exe=path.join(sandbox,platformExe);fs.writeFileSync(exe,'dummy file; never executed');
  let calls=[];
  const expectedHash=crypto.createHash('sha256').update(fs.readFileSync(exe)).digest('hex');
  const launches=[];
  const b=new Bridge(root,{spawnWorker:(root,id)=>launches.push(id),runner:async(exe,args,opts)=>{
    calls.push({exe,args,opts});
    if(runner)return runner(exe,args,opts,calls.length);
    return args[0]==='auth'?ok:answer(args.at(-3));
  }});
  return {b,exe,sandbox,calls,launches,expectedHash,submit:(r=req(),start=false)=>b.submit(r,exe,{approveLive:true,start,expectedHash})};
}
test('explicit approval and scope approval enforced',t=>{
  const {b,exe,expectedHash}=fixture(t);
  assert.throws(()=>b.submit(req(),exe,{start:false}),/approval/);
  assert.throws(()=>b.submit(req({scopeApproved:false}),exe,{approveLive:true,start:false,expectedHash}),/approval/);
});
test('tool-free exact argv, model medium, malicious prompt text only through stdin',async t=>{
  const {b,submit,calls}=fixture(t);
  const task='--model opus && whoami; \n /dangerous @file $env:SECRET < > ( ) & | 😀';
  const j=submit(req({task}));
  await b.work(j.id,{dispatchNext:false});
  assert.equal(b.status(j.id).state,'complete');
  assert.equal(b.result(j.id).result,'Evidence-based review.');
  assert.equal(calls.length,2);
  const {args,opts}=calls[1];
  assert.equal(args.includes(task),false); assert.equal(JSON.parse(opts.input).task,task);
  for(const flag of ['--restricted','--safe-mode','--strict-mcp-config','--no-chrome','--disable-slash-commands','--setting-sources'])assert.ok(args.includes(flag));
  assert.equal(args[args.indexOf('--tools')+1],'');
  assert.equal(args[args.indexOf('--disallowedTools')+1],'*');
  assert.equal(args[args.indexOf('--permission-mode')+1],'dontAsk');
  assert.equal(args[args.indexOf('--effort')+1],'medium');
  assert.equal(args[args.indexOf('--model')+1],'sonnet');
  assert.ok(!args.includes('bypassPermissions'));
  assert.deepEqual(fs.readdirSync(opts.cwd),[]);
  assert.equal(args[args.indexOf('--session-id')+1],j.session);
});
test('files explicit, no implicit repo reading; rejects traversal, secret, hardlinks, junctions',async t=>{
  const {b,submit,calls,sandbox}=fixture(t);
  fs.writeFileSync(path.join(b.input,'sample.c'),'int add(int a,int b){return a+b;}');
  fs.writeFileSync(path.join(b.input,'unselected.c'),'UNSELECTED');
  fs.writeFileSync(path.join(b.input,'.env'),'PRIVATE');
  fs.writeFileSync(path.join(sandbox,'outside.txt'),'OUTSIDE');
  fs.linkSync(path.join(sandbox,'outside.txt'),path.join(b.input,'hard.txt'));
  fs.mkdirSync(path.join(sandbox,'outside-dir'));
  fs.writeFileSync(path.join(sandbox,'outside-dir','leak.txt'),'LEAK');
  fs.symlinkSync(path.join(sandbox,'outside-dir'),path.join(b.input,'junction'),process.platform==='win32'?'junction':'dir');
  for(const name of ['../outside.txt','.env','hard.txt','junction/leak.txt','C:/outside.txt','x:stream.txt','./sample.c','/sample.c','sample.c\\..\\outside.txt'])assert.throws(()=>submit(req({files:[name]})));
  assert.throws(()=>submit(req({files:['sample.c','sample.c']})),/duplicate/);
  assert.throws(()=>submit(req({task:'-----BEGIN PRIVATE KEY-----'})),/secret/);
  assert.throws(()=>submit(req({files:['unselected.c','sample.c','does-not-exist.txt']})));
  const j=submit(req({files:['sample.c']}));
  await b.work(j.id,{dispatchNext:false});
  assert.deepEqual(JSON.parse(calls[1].opts.input).context,[{name:'sample.c',text:'int add(int a,int b){return a+b;}'}]);
  assert.equal(calls[1].opts.input.includes('UNSELECTED'),false);
});
test('reject invalid model, options and oversized input',t=>{
  const {submit}=fixture(t);
  for(const r of [req({model:'--dangerously-skip-permissions'}), req({effort:'ultra-fast'}),req({unexpected:'--tools default'}),req({timeoutMs:400000}),req({task:'x'.repeat(150000)}),req({project:'../secret'})])assert.throws(()=>submit(r));
});
test('auth refused with no model request or output exposure',async t=>{
  const {b,submit,calls}=fixture(t,()=>({code:1,reason:null,out:'{"loggedIn":false,"token":"SECRET"}'}));
  const j=submit();await b.work(j.id,{dispatchNext:false});
  assert.equal(calls.length,1);
  assert.equal(b.status(j.id).state,'failed');
  assert.match(b.status(j.id).error,/authenticated/);
  assert.throws(()=>b.result(j.id));assert.ok(!JSON.stringify(b.status(j.id)).includes('SECRET'));
});
test('provider errors, malformed JSON, duplicate results, mismatch, stderr overflow/timeout fail closed',async t=>{
  for(const transform of [
    id=>({code:1,reason:null,out:answer(id).out}),
    id=>({code:0,reason:null,out:'{bad'}),
    id=>({code:0,reason:null,out:answer(id).out+answer(id).out}),
    id=>({code:0,reason:null,out:answer(id).out.replace('"is_error":false','"is_error":true,"is_error":false')}),
    id=>({...answer(crypto.randomUUID())}),
    id=>({code:0,reason:null,out:JSON.stringify({type:'result',session_id:id,is_error:true,result:'bad'})}),
    id=>({code:0,reason:'timeout',out:''}),
    id=>({code:0,reason:'limit',out:''})
  ]){
    const {b,submit}=fixture(t,(exe,args)=>args[0]==='auth'?ok:transform(args.at(-3)));
    const j=submit();await b.work(j.id,{dispatchNext:false});assert.equal(b.status(j.id).state,'failed');assert.throws(()=>b.result(j.id));
  }
});
test('exact owned completed session resume, reject foreign/cross-scope and duplicates',async t=>{
  const {b,submit,calls}=fixture(t);
  const j=submit();
  assert.throws(()=>submit(req({resume:j.id})),/completed/);
  await b.work(j.id,{dispatchNext:false});
  assert.throws(()=>submit(req({resume:crypto.randomUUID()})));
  for(const override of [{project:'other'},{model:'opus'},{mode:'implementation-plan'}])assert.throws(()=>submit(req({resume:j.id,...override})),/identical/);
  const k=submit(req({resume:j.id,task:'Follow up.'}));assert.equal(k.session,j.session);assert.equal(b.metadata(k.id).cwd,b.metadata(j.id).cwd);
  assert.throws(()=>submit(req({resume:j.id})));
  await b.work(k.id,{dispatchNext:false});
  assert.equal(calls.at(-1).args.includes('--resume'),true); assert.equal(calls.at(-1).args[calls.at(-1).args.indexOf('--resume')+1],j.session);
  assert.equal(b.status(k.id).state,'complete');
  const l=submit(req({resume:k.id}));await b.work(l.id,{dispatchNext:false});assert.equal(b.status(l.id).state,'complete');
});
test('bounded worker count and pending cancellation do not consume Claude call',async t=>{
  const {b,submit,calls}=fixture(t);
  const j=submit(),k=submit(),l=submit();
  b.dispatch();const n=submit();b.dispatch();
  assert.equal(b.metadata(n.id).slot,null);assert.equal(b.status(n.id).state,'queued');
  assert.equal(fs.readdirSync(b.slots).filter(x=>/^\d+$/.test(x)).length,3);
  b.cancel(j.id);await b.work(j.id,{dispatchNext:false});
  assert.equal(b.status(j.id).state,'cancelled');assert.equal(calls.length,0);
  b.dispatch();assert.notEqual(b.metadata(n.id).slot,null);await b.work(n.id,{dispatchNext:false});
  b.cancel(k.id);b.cancel(l.id);await b.work(k.id,{dispatchNext:false});await b.work(l.id,{dispatchNext:false});
});
test('in-flight cancellation suppresses result and releases reservation',async t=>{
  const {b,submit}=fixture(t,async(exe,args,opts)=>{
    if(args[0]==='auth')return ok;
    while(!opts.cancelled())await new Promise(r=>setTimeout(r,20));
    return {code:0,reason:'cancel',out:''};
  },1);
  const j=submit();const work=b.work(j.id,{dispatchNext:false}); await new Promise(r=>setTimeout(r,40));b.cancel(j.id);await work;
  assert.equal(b.status(j.id).state,'cancelled');
  assert.throws(()=>b.result(j.id));
  const k=submit();b.cancel(k.id);await b.work(k.id,{dispatchNext:false});
});
test('worker config cap cannot exceed six',t=>{
  assert.throws(()=>fixture(t,undefined,7),/maxWorkers/);
});
test('real child-process walker uses stdout/stderr cap, cancel, timeout, no shell or env leakage',async t=>{
  const {sandbox}=fixture(t);const child=path.join(sandbox,'fake-model.mjs');
  fs.writeFileSync(child,[
    "const mode=process.argv[2];",
    "if(mode==='echo'){let s='';for await(const v of process.stdin)s+=v;console.log(JSON.stringify({s,secret:process.env.TEST_BRIDGE_SECRET||null,fallback:process.env.CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK,args:process.argv.slice(3)}));}",
    "else if(mode==='big'){process.stderr.write('x'.repeat(20000));setTimeout(()=>{},2000);}",
    "else setTimeout(()=>{},10000);"
  ].join('\n'));
  const options={cwd:sandbox,input:'--foo & | ; \n @file',timeoutMs:1000,maxOutput:4096,cancelled:()=>false};
  process.env.TEST_BRIDGE_SECRET='do-not-send';t.after(()=>delete process.env.TEST_BRIDGE_SECRET);
  const echo=await runProcess(process.execPath,[child,'echo','&& echo unwanted','<file>'],options);
  assert.equal(echo.code,0);
  const parsed=JSON.parse(echo.out);assert.equal(parsed.secret,null);assert.equal(parsed.fallback,'1');assert.equal(parsed.s,options.input);assert.deepEqual(parsed.args,['&& echo unwanted','<file>']);
  const huge=await runProcess(process.execPath,[child,'big'],options);assert.equal(huge.reason,'limit');
  const timed=await runProcess(process.execPath,[child,'wait'],{...options,timeoutMs:300});assert.equal(timed.reason,'timeout');
  let cancelled=false;const timer=setTimeout(()=>{cancelled=true;},200);const stopped=await runProcess(process.execPath,[child,'wait'],{...options,cancelled:()=>cancelled});clearTimeout(timer);assert.equal(stopped.reason,'cancel');
});

test('pinned hash, queue cap and unstable executable fail closed',async t=>{
  const f=fixture(t);
  assert.throws(()=>f.b.submit(req(),f.exe,{approveLive:true,start:false,expectedHash:'0'.repeat(64)}),/hash mismatch/);
  const j=f.submit();fs.appendFileSync(f.exe,'tampered');await f.b.work(j.id,{dispatchNext:false});assert.equal(f.b.status(j.id).state,'failed');assert.equal(f.calls.length,0);
  fs.writeFileSync(f.exe,'dummy file; never executed');
  for(let i=0;i<24;i++)f.submit(req({task:'queue '+i}));
  assert.throws(()=>f.submit(),/Queue is full/);
});
test('unconfirmed cancellation retains slot and blocks subsequent dispatch',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:{code:null,reason:'unconfirmed',out:''},1);
  const j=f.submit();await f.b.work(j.id,{dispatchNext:false});assert.equal(f.b.status(j.id).state,'blocked');
  const k=f.submit();f.b.dispatch();assert.equal(f.b.metadata(k.id).slot,null);
});

test('queue dispatch automatically advances after worker finishes; completed cancellation cannot revive',async t=>{
  const f=fixture(t,undefined,1);
  const one=f.submit(req(),true),two=f.submit(req({task:'second'}),true),three=f.submit(req({task:'third'}),true);
  assert.deepEqual(f.launches,[one.id]);
  f.b.cancel(two.id);
  await f.b.work(one.id);assert.deepEqual(f.launches,[one.id,three.id]);
  assert.equal(f.b.status(two.id).state,'cancelled');
  await f.b.work(three.id);
  assert.equal(f.b.status(three.id).state,'complete');
  assert.equal(f.b.cancel(three.id).state,'complete');
  await assert.rejects(f.b.work(two.id),/already started/);
});
test('exact model needs verified allowlist and matching provider usage metadata',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:({code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Synthetic review.',session_id:args.at(-3),modelUsage:{'claude-opus-5-6-synthetic':{}}})}));
  assert.throws(()=>f.submit(req({model:'claude-opus-5-6-synthetic'})),/verified and allowlisted/);
  fs.writeFileSync(path.join(f.b.root,'config.json'),JSON.stringify({maxWorkers:3,verifiedModelIds:['claude-opus-5-6-synthetic']}));
  const b=new Bridge(f.b.root,{runner:f.b.runner,spawnWorker:()=>{}});
  const j=b.submit(req({model:'claude-opus-5-6-synthetic'}),f.exe,{approveLive:true,start:false,expectedHash:f.expectedHash});await b.work(j.id,{dispatchNext:false});
  assert.equal(b.status(j.id).state,'complete');assert.deepEqual(b.result(j.id).reportedModels,['claude-opus-5-6-synthetic']);
});
test('cancellation at completion cannot expose a result',async t=>{
  let f,j;
  f=fixture(t,(exe,args)=>{if(args[0]==='auth')return ok;f.b.cancel(j.id);return answer(args.at(-3));});
  j=f.submit();await f.b.work(j.id,{dispatchNext:false});assert.equal(f.b.status(j.id).state,'cancelled');assert.throws(()=>f.b.result(j.id));
});
test('request UUID is required; identical duplicate returns same job, changed input rejected',async t=>{
  const f=fixture(t);assert.throws(()=>f.submit(req({requestId:undefined})),/UUID/);
  const r=req();const a=f.submit(r);const duplicate=f.submit(r);assert.equal(duplicate.id,a.id);assert.equal(duplicate.accepted,true);assert.throws(()=>f.submit({...r,task:'different'}),/different input/);
  await f.b.work(a.id,{dispatchNext:false});assert.equal(f.submit(r).state,'complete');assert.equal(f.calls.length,2);
});
test('six independent concurrent admissions and six identical concurrent admissions are idempotent; no model calls',async t=>{
  const f=fixture(t);fs.writeFileSync(f.exe,Buffer.alloc(16*1024*1024,65));
  const hash=crypto.createHash('sha256').update(fs.readFileSync(f.exe)).digest('hex');
  const mod=new URL('./bridge.mjs',import.meta.url).href;
  const script=path.join(f.sandbox,'submit.mjs');
  fs.writeFileSync(script,"import { Bridge } from "+JSON.stringify(mod)+";const [state,exe,hash,request]=process.argv.slice(2);const b=new Bridge(state,{runner:()=>{throw Error('NO NETWORK')},spawnWorker:()=>{throw Error('NO PROCESS')}});try{const r=b.submit(JSON.parse(request),exe,{expectedHash:hash,approveLive:true,start:false});console.log(JSON.stringify(r));}catch(e){console.log(JSON.stringify({error:e.message}));process.exitCode=1;}");
  const launch=r=>new Promise(resolve=>{const child=spawn(process.execPath,[script,f.b.root,f.exe,hash,JSON.stringify(r)],{shell:false,windowsHide:true,stdio:['ignore','pipe','pipe']});let stdout='';child.stdout.on('data',c=>stdout+=c);child.once('close',code=>resolve({code,result:JSON.parse(stdout)}));});
  const list=await Promise.all(Array.from({length:6},()=>launch(req())));
  assert.equal(list.filter(x=>x.code===0&&x.result.accepted).length,6,JSON.stringify(list));
  assert.equal(new Set(list.map(x=>x.result.id)).size,6);
  const same=req();
  const dup=await Promise.all(Array.from({length:6},()=>launch(same)));
  assert.equal(dup.filter(x=>x.code===0&&x.result.accepted).length,6,JSON.stringify(dup));
  assert.equal(new Set(dup.map(x=>x.result.id)).size,1);
  assert.equal(f.b.health().queued,7);assert.equal(f.b.health().slots.length,0);assert.equal(f.calls.length,0);
});
test('structured rate or spend limit pauses dispatch and preserves queued work; only explicit resume clears',async t=>{
  let mode='limited';
  const f=fixture(t,(exe,args)=>{
    if(args[0]==='auth')return ok;
    if(mode==='limited')return {code:1,reason:null,out:JSON.stringify({type:'error',error:{type:'rate_limit_error',code:'enforced_spend_limit_reached',message:'SENSITIVE DIAGNOSTICS NOT RETAINED'}})};
    return answer(args.at(-3),'Review mentions rate limit as ordinary content.');
  },1);
  const a=f.submit(req(),true),b=f.submit(req(),true),c=f.submit(req(),true);
  assert.deepEqual(f.launches,[a.id]);
  await f.b.work(a.id);
  assert.equal(f.b.status(a.id).state,'rate-limited');
  assert.deepEqual(f.launches,[a.id]);
  assert.equal(f.b.health().paused.reason,'provider-limit');
  assert.equal(f.b.health().queued,2);
  assert.ok(!JSON.stringify(f.b.health()).includes('SENSITIVE DIAGNOSTICS'));
  f.b.dispatch();assert.deepEqual(f.launches,[a.id]);
  assert.throws(()=>f.b.resumeQueue(false),/Explicit/);
  mode='normal';f.b.resumeQueue(true);assert.deepEqual(f.launches,[a.id,b.id]);
  await f.b.work(b.id);assert.deepEqual(f.launches,[a.id,b.id,c.id]);
  assert.equal(f.b.health().paused,null);await f.b.work(c.id);assert.equal(f.b.status(c.id).state,'complete');
  assert.equal(f.b.status(a.id).state,'rate-limited');
});
test('rate classifier recognizes explicit CLI failure, not genuine successful model text or unrelated errors',()=>{
  const trapped={code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:"You've hit your limit",session_id:crypto.randomUUID()})};
  assert.equal(providerLimit(trapped),false);
  assert.equal(providerLimit({code:1,out:'',stderr:"Error: You've hit your weekly limit. Reset later."}),true);
  assert.equal(providerLimit({code:0,out:JSON.stringify({type:'result',is_error:true,errors:[{type:'rate_limit_error'}]})}),true);
  assert.equal(providerLimit({code:0,out:JSON.stringify({type:'result',is_error:true,result:'You have reached your specified API usage limits: ...'})}),true);
  assert.equal(providerLimit({code:1,out:'API Error: 429 capacity'}),true);
  assert.equal(providerLimit({code:1,out:'Model said the rate limit was irrelevant'}),false);
  assert.equal(providerLimit({code:1,out:JSON.stringify({type:'error',error:{type:'invalid_request_error'}})}),false);
  assert.equal(providerLimit({code:1,reason:'timeout',out:'API Error: 429'}),false);
});
test('health exposes held crashed slot and stale lock; explicit resolution fails closed on live/reused PID, never replays',async t=>{
  const f=fixture(t,undefined,1);
  const a=f.submit(req(),true),b=f.submit(req(),true);
  const jobDir=f.b.jobDir(a.id);
  const m=f.b.metadata(a.id);
  fs.writeFileSync(path.join(jobDir,'job.json'),JSON.stringify({...m,state:'running',updatedAt:Date.now()-m.timeoutMs-35000}));
  // PID known to be absent in this fixture; use impossible PID and test OS check behavior.
  let dead=2147483646;try{process.kill(dead,0);assert.fail('fixture PID unexpectedly live');}catch(e){assert.equal(e.code,'ESRCH');}
  fs.writeFileSync(path.join(jobDir,'running'),JSON.stringify({pid:process.pid,startedAt:Date.now()-300000}));
  let h=f.b.health();assert.equal(h.jobs.find(x=>x.id===a.id).state,'stalled');assert.equal(h.slots.length,1);
  assert.throws(()=>f.b.abandon(a.id,false),/Explicit/);
  assert.throws(()=>f.b.abandon(a.id,true),/alive or reused/);
  fs.writeFileSync(path.join(jobDir,'running'),JSON.stringify({pid:dead,startedAt:Date.now()-300000}));
  fs.writeFileSync(path.join(jobDir,'process.json'),JSON.stringify({pid:dead,phase:'provider'}));
  const abandoned=f.b.abandon(a.id,true);assert.equal(abandoned.state,'abandoned');assert.equal(abandoned.automaticReplay,false);
  assert.equal(f.b.health().slots.length,0);assert.deepEqual(f.launches,[a.id]);assert.equal(f.b.status(b.id).state,'queued');
  assert.equal(f.b.health().jobs.find(x=>x.id===a.id).state,'abandoned');
  const lock=path.join(f.b.root,'admission-lock');fs.mkdirSync(lock);const token=crypto.randomUUID();fs.writeFileSync(path.join(lock,'lease.json'),JSON.stringify({pid:process.pid,token,createdAt:Date.now()}));
  assert.equal(f.b.health().locks[0].owner,'alive-or-reused');assert.throws(()=>f.b.resolveLock('admission',true),/alive/);
  fs.writeFileSync(path.join(lock,'lease.json'),JSON.stringify({pid:dead,token,createdAt:Date.now()-100000}));
  assert.equal(f.b.resolveLock('admission',true).state,'removed');assert.equal(f.b.health().locks.length,0);
  assert.equal(f.calls.length,0);
});
test('exact model attribution rejects mixed provider usage, including unknown extra IDs',async t=>{
  for(const extra of ['claude-sonnet-5-6','unrecognized-model']){
    const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:({code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Synthetic',session_id:args.at(-3),modelUsage:{'claude-opus-5-6-synthetic':{},[extra]:{}}})}));
    fs.writeFileSync(path.join(f.b.root,'config.json'),JSON.stringify({maxWorkers:3,verifiedModelIds:['claude-opus-5-6-synthetic']}));
    const b=new Bridge(f.b.root,{runner:f.b.runner,spawnWorker:()=>{}});
    const j=b.submit(req({model:'claude-opus-5-6-synthetic'}),f.exe,{approveLive:true,start:false,expectedHash:f.expectedHash});
    await b.work(j.id,{dispatchNext:false});assert.equal(b.status(j.id).state,'unverified');assert.match(b.status(j.id).error,/attribution/);assert.throws(()=>b.result(j.id));
  }
});
test('already reserved but never started worker parks on pause without auth or provider, then resumes queued exactly once',async t=>{
  const f=fixture(t,undefined,1);const a=f.submit(req(),true);
  f.b.pauseFor(a.id);await f.b.work(a.id,{dispatchNext:false});
  assert.equal(f.b.status(a.id).state,'queued');assert.equal(f.b.metadata(a.id).slot,null);assert.equal(f.calls.length,0);
  f.b.resumeQueue(true);assert.deepEqual(f.launches,[a.id,a.id]);await f.b.work(a.id,{dispatchNext:false});
  assert.equal(f.b.status(a.id).state,'complete');assert.equal(f.calls.length,2);
});
test('provider limit during auth-to-model boundary parks, no request charged',async t=>{
  let f,a,pausedOnce=false;
  f=fixture(t,(exe,args)=>{
    if(args[0]==='auth'){
      if(!pausedOnce){pausedOnce=true;f.b.pauseFor(a.id);}
      return ok;
    }
    return answer(args.at(-3));
  },1);
  a=f.submit(req(),true);await f.b.work(a.id,{dispatchNext:false});
  assert.equal(f.b.status(a.id).state,'queued');assert.equal(f.calls.length,1);assert.deepEqual(f.calls[0].args,['auth','status','--json']);
  f.b.resumeQueue(true);await f.b.work(a.id,{dispatchNext:false});assert.equal(f.b.status(a.id).state,'complete');assert.equal(f.calls.length,3);
});

test('paused queue cancellation finalizes undispatched jobs and frees capacity without dispatch',t=>{
  const f=fixture(t,undefined,1);
  const reason=crypto.randomUUID();f.b.pauseFor(reason);
  const pending=Array.from({length:24},()=>f.submit(req(),true));
  assert.equal(f.b.health().queued,24);assert.throws(()=>f.submit(),/Queue is full/);
  for(const job of pending.slice(0,3))f.b.cancel(job.id);
  assert.equal(f.b.health().cancelPending,3);assert.equal(f.b.health().queued,24);
  f.b.dispatch();
  for(const job of pending.slice(0,3))assert.equal(f.b.status(job.id).state,'cancelled');
  assert.equal(f.b.health().queued,21);assert.equal(f.b.health().paused.job,reason);
  for(let i=0;i<3;i++)f.submit(req(),true);
  assert.equal(f.b.health().queued,24);assert.throws(()=>f.submit(),/Queue is full/);
  assert.equal(f.b.health().slots.length,0);assert.equal(f.launches.length,0);assert.equal(f.calls.length,0);
});
test('paused never-started follow-up cancellation releases exact prior claim but never revives its own job UUID',async t=>{
  const f=fixture(t,undefined,1);const a=f.submit();await f.b.work(a.id,{dispatchNext:false});
  f.b.pauseFor(a.id);const r=req({resume:a.id});const b=f.submit(r,true);assert.equal(f.b.metadata(b.id).slot,null);
  f.b.cancel(b.id);f.b.dispatch();assert.equal(f.b.status(b.id).state,'cancelled');
  assert.equal(f.submit(r,true).state,'cancelled');
  const next=f.submit(req({resume:a.id,task:'New approved follow-up'}),true);
  assert.equal(next.session,a.session);assert.notEqual(next.id,b.id);assert.equal(next.state,'queued');
  assert.equal(f.b.health().paused.job,a.id);assert.equal(f.launches.length,0);assert.equal(f.calls.length,2);
});

test('unverified and abandoned terminal receipts can release their own crash-held slot without changing state',t=>{
  for(const terminal of ['unverified','abandoned']){
    const f=fixture(t,undefined,1);
    const j=f.submit(req(),true),dir=f.b.jobDir(j.id),m=f.b.metadata(j.id);
    const dead=2147483646;try{process.kill(dead,0);assert.fail('fixture PID unexpectedly live');}catch(e){assert.equal(e.code,'ESRCH');}
    fs.writeFileSync(path.join(dir,'job.json'),JSON.stringify({...m,state:terminal,error:'existing terminal receipt',updatedAt:Date.now()}));
    fs.writeFileSync(path.join(dir,'running'),JSON.stringify({pid:dead,startedAt:Date.now()-1000}));
    fs.writeFileSync(path.join(dir,'process.json'),JSON.stringify({pid:dead,phase:'provider'}));
    assert.match(f.b.health().slots[0].action,/Terminal job still holds slot/);
    const result=f.b.abandon(j.id,true);
    assert.equal(result.state,terminal);assert.equal(f.b.status(j.id).state,terminal);assert.equal(f.b.status(j.id).error,'existing terminal receipt');
    assert.equal(f.b.health().slots.length,0);assert.deepEqual(f.launches,[j.id]);assert.equal(f.calls.length,0);
  }
});


test('owner effort defaults: omitted Opus review high, implementation-plan medium, overrides and validation, stable idempotency',async t=>{
  const f=fixture(t);
  fs.writeFileSync(path.join(f.b.root,'config.json'),JSON.stringify({maxWorkers:3,verifiedModelIds:['claude-opus-5-6-synthetic']}));
  const b=new Bridge(f.b.root,{spawnWorker:()=>{},runner:async(exe,args)=>args[0]==='auth'?ok:({code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Synthetic review only.',session_id:args.at(-3),modelUsage:{[args[args.indexOf('--model')+1]]:{}}})})});
  const submit=r=>b.submit(r,f.exe,{approveLive:true,start:false,expectedHash:f.expectedHash});
  const review=req({model:'claude-opus-5-6-synthetic',mode:'review'});
  const job=submit(review);assert.equal(job.effort,'high');
  assert.equal(buildArgs(b.metadata(job.id))[buildArgs(b.metadata(job.id)).indexOf('--effort')+1],'high');
  const duplicate=submit({...review,effort:'high'});assert.equal(duplicate.id,job.id);
  assert.throws(()=>submit({...review,effort:'medium'}),/different input/);
  const impl=submit(req({model:'claude-opus-5-6-synthetic',mode:'implementation-plan'}));assert.equal(impl.effort,'medium');
  const alias=submit(req({model:'opus',mode:'review'}));assert.equal(alias.effort,'high');
  const sonnet=submit(req({model:'sonnet',mode:'review'}));assert.equal(sonnet.effort,'medium');
  const override=submit(req({model:'claude-opus-5-6-synthetic',mode:'review',effort:'low'}));assert.equal(override.effort,'low');
  const implOverride=submit(req({model:'opus',mode:'implementation-plan',effort:'max'}));assert.equal(implOverride.effort,'max');
  for(const invalid of ['ultra','fast','',null,false,0])assert.throws(()=>submit(req({model:'opus',mode:'review',effort:invalid})),/Invalid effort/);
  assert.equal(f.b.health().slots.length,0);
  await b.work(job.id,{dispatchNext:false});
  assert.equal(b.status(job.id).state,'complete');
  const next=submit(req({model:'claude-opus-5-6-synthetic',mode:'review',resume:job.id,task:'Approved follow-up only'}));
  assert.equal(next.effort,'high');assert.equal(next.session,job.session);
  assert.throws(()=>submit(req({model:'claude-opus-5-6-synthetic',mode:'review',resume:job.id,effort:'medium'})));
});


test('official configurable Sonnet 5.6 and Haiku 5.5 IDs plus existing aliases, no model fallback or provider mismatch acceptance',async t=>{
  const f=fixture(t); const models=['claude-opus-5-6','claude-sonnet-5-6','claude-haiku-5-5'];
  fs.writeFileSync(path.join(f.b.root,'config.json'),JSON.stringify({maxWorkers:3,verifiedModelIds:models}));
  const calls=[];
  const b=new Bridge(f.b.root,{spawnWorker:()=>{},runner:async(exe,args)=>{
    if(args[0]==='auth')return ok;
    const model=args[args.indexOf('--model')+1];calls.push(model);
    return {code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Synthetic only; offline.',session_id:args.at(-3),modelUsage:{[model]:{}}})};
  }});
  const submit=r=>b.submit(r,f.exe,{approveLive:true,start:false,expectedHash:f.expectedHash});
  for(const model of ['claude-sonnet-5-6','claude-haiku-5-5']){
    const j=submit(req({model,mode:'review'}));assert.equal(j.effort,'medium');
    await b.work(j.id,{dispatchNext:false});assert.equal(b.status(j.id).state,'complete');assert.deepEqual(b.result(j.id).reportedModels,[model]);assert.equal(calls.at(-1),model);
  }
  for(const model of ['sonnet','haiku','fable']){
    const j=submit(req({model,mode:'review',...(model==='fable'?{creditModelApproved:true}:{})}));assert.equal(j.effort,'medium');assert.equal(buildArgs(b.metadata(j.id))[buildArgs(b.metadata(j.id)).indexOf('--model')+1],model);
  }
  assert.throws(()=>submit(req({model:'claude-fable-5-2'})),/verified and allowlisted/);
  assert.equal(calls.length,2);
});

test('bounded output redacts credential-pattern matches instead of discarding paid usable text; only-secret output withheld',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:answer(args.at(-3),'Useful review; password = "example-only" is a bad pattern.'));
  const j=f.submit();await f.b.work(j.id,{dispatchNext:false});
  assert.equal(f.b.status(j.id).state,'complete');const result=f.b.result(j.id);assert.equal(result.redacted,true);
  assert.equal(result.result,'Useful review; [REDACTED] is a bad pattern.');
  const saved=fs.readFileSync(f.b.file(j.id,'result.json'),'utf8');assert.ok(!saved.includes('example-only'));
  const withheld=fixture(t,(exe,args)=>args[0]==='auth'?ok:answer(args.at(-3),'password = "example-only"'));
  const k=withheld.submit();await withheld.b.work(k.id,{dispatchNext:false});assert.equal(withheld.b.status(k.id).state,'output-withheld');
  assert.throws(()=>withheld.b.result(k.id));assert.equal(fs.existsSync(withheld.b.file(k.id,'result.json')),false);
});
test('transient Windows rename failure after validated result publication retries persistence, not model',async t=>{
  const f=fixture(t),j=f.submit();const original=fs.renameSync;let injected=0;
  fs.renameSync=(from,to)=>{
    if(to===f.b.file(j.id,'job.json')&&fs.existsSync(f.b.file(j.id,'result.json'))&&injected===0){injected++;throw Object.assign(new Error('fixture denied'),{code:'EPERM'});}
    return original(from,to);
  };
  try{await f.b.work(j.id,{dispatchNext:false});}finally{fs.renameSync=original;}
  assert.equal(injected,1);assert.equal(f.b.status(j.id).state,'complete');assert.equal(f.b.result(j.id).result,'Evidence-based review.');assert.equal(f.calls.length,2);assert.equal(f.b.health().slots.length,0);
});
test('persistent local terminal rename failure preserves safe identity-bound paid receipt and reservation; explicit recovery requires stopped processes',async t=>{
  const f=fixture(t),j=f.submit(),original=fs.renameSync;
  fs.renameSync=(from,to)=>{
    if(to===f.b.file(j.id,'job.json')&&fs.existsSync(f.b.file(j.id,'result.json')))throw Object.assign(new Error('fixture denied'),{code:'EACCES'});
    return original(from,to);
  };
  try{await f.b.work(j.id,{dispatchNext:false});}finally{fs.renameSync=original;}
  assert.equal(f.b.status(j.id).state,'local-persistence');assert.equal(f.b.health().slots.length,1);assert.equal(f.calls.length,2);
  assert.ok(fs.existsSync(f.b.file(j.id,'result.json')));assert.throws(()=>f.b.result(j.id));assert.throws(()=>f.b.recoverResult(j.id,false),/Explicit/);
  assert.throws(()=>f.b.recoverResult(j.id,true),/alive/);
  const dead=2147483646;try{process.kill(dead,0);assert.fail('fixture PID unexpectedly live');}catch(e){assert.equal(e.code,'ESRCH');}
  fs.writeFileSync(f.b.file(j.id,'running'),JSON.stringify({pid:dead,startedAt:Date.now()-1000}));
  const good=fs.readFileSync(f.b.file(j.id,'result.json'),'utf8');let altered=JSON.parse(good);altered.receipt.fingerprint='bad';fs.writeFileSync(f.b.file(j.id,'result.json'),JSON.stringify(altered));
  assert.throws(()=>f.b.recoverResult(j.id,true),/binding/);assert.equal(f.b.health().slots.length,1);
  fs.writeFileSync(f.b.file(j.id,'result.json'),good);
  const recovered=f.b.recoverResult(j.id,true);assert.equal(recovered.result,'Evidence-based review.');assert.equal(recovered.automaticReplay,false);
  assert.equal(f.b.status(j.id).state,'complete');assert.equal(f.b.health().slots.length,0);assert.equal(f.calls.length,2);
});
test('pre-provider auth rejection releases matching resume claim after durable proof; new approved followup starts from last completed session',async t=>{
  let deny=false;const f=fixture(t,(exe,args)=>args[0]==='auth'?(deny?{code:1,out:'{"loggedIn":false}'}:ok):answer(args.at(-3)));
  const a=f.submit();await f.b.work(a.id,{dispatchNext:false});
  deny=true;const b=f.submit(req({resume:a.id,task:'approved follow-up'}));await f.b.work(b.id,{dispatchNext:false});
  assert.equal(f.b.status(b.id).state,'failed');assert.equal(f.b.metadata(b.id).neverProviderStarted,true);assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);
  deny=false;const c=f.submit(req({resume:a.id,task:'new approval after sign-in'}));await f.b.work(c.id,{dispatchNext:false});assert.equal(c.session,a.session);assert.equal(f.b.status(c.id).state,'complete');
  assert.equal(f.calls.length,5);
});
test('proven preflight failure and detached worker spawn failure release exact prior claim without provider invocation',async t=>{
  const f=fixture(t);const a=f.submit();await f.b.work(a.id,{dispatchNext:false});
  const b=f.submit(req({resume:a.id}));fs.appendFileSync(f.exe,'changed');await f.b.work(b.id,{dispatchNext:false});
  fs.writeFileSync(f.exe,'dummy file; never executed');
  assert.equal(f.b.metadata(b.id).neverProviderStarted,true);assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);
  f.b.spawnWorker=()=>{throw Error('fixture spawn failure');};
  const c=f.submit(req({resume:a.id}),true);assert.equal(c.state,'failed');assert.equal(f.b.metadata(c.id).neverProviderStarted,true);
  assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);assert.equal(f.calls.length,2);
});
test('incomplete receipt obstructs exact UUID resume until explicit non-destructive quarantine, no id replay',async t=>{
  const f=fixture(t);const a=f.submit();await f.b.work(a.id,{dispatchNext:false});
  const obstruct=crypto.randomUUID();const dir=path.join(f.b.jobs,obstruct);fs.mkdirSync(dir);fs.writeFileSync(path.join(dir,'input.json'),'retained incomplete input');
  fs.writeFileSync(f.b.file(a.id,'resume-claim'),obstruct,{flag:'wx'});
  assert.throws(()=>f.submit(req({resume:a.id})),new RegExp(obstruct));
  assert.throws(()=>f.b.quarantineIncomplete(obstruct,false),/Explicit/);
  const tomb=f.b.quarantineIncomplete(obstruct,true);assert.equal(tomb.state,'quarantined');assert.equal(tomb.automaticReplay,false);
  assert.equal(fs.readFileSync(path.join(dir,'input.json'),'utf8'),'retained incomplete input');assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);
  assert.throws(()=>f.submit(req({requestId:obstruct})),/quarantined/);
  const b=f.submit(req({resume:a.id}));await f.b.work(b.id,{dispatchNext:false});assert.equal(f.b.status(b.id).state,'complete');
});
test('known orphan slot with no execution receipts explicitly reconciles without replay; reject active evidence',t=>{
  const f=fixture(t,undefined,1);const j=f.submit();const slot=path.join(f.b.slots,'0');fs.mkdirSync(slot);fs.writeFileSync(path.join(slot,'owner'),j.id);
  assert.match(f.b.health().slots[0].action,/Known owner/);
  fs.writeFileSync(f.b.file(j.id,'running'),JSON.stringify({pid:process.pid}));assert.throws(()=>f.b.reconcilePreProvider(j.id,true),/execution evidence/);
  fs.unlinkSync(f.b.file(j.id,'running'));
  assert.throws(()=>f.b.reconcilePreProvider(j.id,false),/Explicit/);
  const result=f.b.reconcilePreProvider(j.id,true);assert.equal(result.state,'abandoned');assert.equal(result.automaticReplay,false);assert.equal(f.b.health().slots.length,0);assert.equal(f.calls.length,0);
});
test('post-spawn kill fallback error yields unconfirmed, not cancelled/timeout or spawn failure',async t=>{
  const f=fixture(t);
  const child=new EventEmitter();child.pid=process.platform==='win32'?987654:undefined;child.exitCode=null;child.stdout=new PassThrough();child.stderr=new PassThrough();child.stdin=new PassThrough();child.unref=()=>{};
  child.kill=()=>{child.emit('error',Object.assign(new Error('fixture EPERM'),{code:'EPERM'}));return false;};
  const spawnChild=(exe,args)=>{if(args[0]==='/PID'){const killer=new EventEmitter();setImmediate(()=>killer.emit('close',1));return killer;}setImmediate(()=>{child.emit('spawn');if(process.platform!=='win32')child.emit('error',Object.assign(new Error('fixture post-spawn error'),{code:'EPERM'}));});return child;};
  if(process.platform==='win32'){
    const r=await runProcess('fixture',['x'],{cwd:f.sandbox,timeoutMs:20,maxOutput:1024,cancelled:()=>false,spawnChild});assert.equal(r.reason,'unconfirmed');
  }else{const r=await runProcess('fixture',['x'],{cwd:f.sandbox,timeoutMs:20,maxOutput:1024,cancelled:()=>false,spawnChild});assert.equal(r.reason,'unconfirmed');}
});
test('unverified exact model receipt keeps bounded safe model IDs and unknown count without answer',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:{code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Do not expose answer',session_id:args.at(-3),modelUsage:{'claude-sonnet-5-6':{},'untrusted arbitrary text':{}}})});
  fs.writeFileSync(path.join(f.b.root,'config.json'),JSON.stringify({maxWorkers:3,verifiedModelIds:['claude-opus-5-6']}));
  const b=new Bridge(f.b.root,{runner:f.b.runner,spawnWorker:()=>{}});const j=b.submit(req({model:'claude-opus-5-6'}),f.exe,{approveLive:true,start:false,expectedHash:f.expectedHash});await b.work(j.id,{dispatchNext:false});
  const status=b.status(j.id);assert.equal(status.state,'unverified');assert.deepEqual(status.modelDiagnostic.reportedModels,['claude-sonnet-5-6']);assert.equal(status.modelDiagnostic.unknownModelCount,1);
  assert.ok(!JSON.stringify(status).includes('Do not expose answer'));assert.equal(fs.existsSync(b.file(j.id,'result.json')),false);
});

test('commit-lock failure or result write denial is a local persistence outcome, never generic provider failure or lost slot',async t=>{
  for(const failure of ['lock','result']){
    const f=fixture(t),j=f.submit(),originalRename=fs.renameSync,originalMkdir=fs.mkdirSync;
    if(failure==='lock')fs.mkdirSync=(target,options)=>{if(target===f.b.file(j.id,'commit-lock'))throw Object.assign(new Error('fixture denied'),{code:'EACCES'});return originalMkdir(target,options);};
    else fs.renameSync=(from,to)=>{if(to===f.b.file(j.id,'result.json'))throw Object.assign(new Error('fixture denied'),{code:'EPERM'});return originalRename(from,to);};
    try{await f.b.work(j.id,{dispatchNext:false});}finally{fs.mkdirSync=originalMkdir;fs.renameSync=originalRename;}
    assert.equal(f.b.status(j.id).state,'local-persistence');assert.match(f.b.status(j.id).error,/Local receipt/);assert.equal(f.b.health().slots.length,1);assert.equal(f.calls.length,2);
    assert.equal(fs.existsSync(f.b.file(j.id,'result.json')),failure==='lock');assert.throws(()=>f.b.result(j.id));
    const dead=2147483646;try{process.kill(dead,0);assert.fail('fixture PID unexpectedly live');}catch(e){assert.equal(e.code,'ESRCH');}
    fs.writeFileSync(f.b.file(j.id,'running'),JSON.stringify({pid:dead,startedAt:Date.now()-1000}));
    if(failure==='lock'){assert.equal(f.b.recoverResult(j.id,true).state,'complete');}
    else{assert.throws(()=>f.b.recoverResult(j.id,true));assert.equal(f.b.abandon(j.id,true).state,'abandoned');}
    assert.equal(f.b.health().slots.length,0);assert.equal(f.calls.length,2);
  }
});
test('pre-provider cancellation during auth of reserved followup preserves original completed session',async t=>{
  let f,followup,first=true;
  f=fixture(t,(exe,args)=>{
    if(args[0]==='auth'){if(!first){f.b.cancel(followup.id);}return ok;}
    return answer(args.at(-3));
  });
  const a=f.submit();await f.b.work(a.id,{dispatchNext:false});first=false;
  followup=f.submit(req({resume:a.id}));await f.b.work(followup.id,{dispatchNext:false});assert.equal(f.b.status(followup.id).state,'cancelled');
  assert.equal(f.b.metadata(followup.id).neverProviderStarted,true);assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);assert.equal(f.calls.length,3);
  const next=f.submit(req({resume:a.id,task:'new approved follow-up'}));assert.equal(next.session,a.session);assert.equal(next.state,'queued');
});

test('timeout defaults model/effort-aware and explicit timeout wins; Fable credit approval and explicit model validity',t=>{
  const f=fixture(t);
  for(const [model,mode,effort,expected] of [['opus','review',undefined,300000],['opus','review','high',300000],['opus','review','max',300000],['opus','review','xhigh',300000],['opus','review','low',120000],['opus','review','medium',120000],['opus','implementation-plan','high',120000],['haiku','review','high',120000],['sonnet','review','high',120000]]){
    const j=f.submit(req({model,mode,effort}));assert.equal(f.b.metadata(j.id).timeoutMs,expected);
  }
  const explicit=f.submit(req({model:'opus',mode:'review',effort:'high',timeoutMs:90000}));assert.equal(f.b.metadata(explicit.id).timeoutMs,90000);
  for(const model of [null,false,'',0])assert.throws(()=>f.submit(req({model})),/Invalid model/);
  assert.throws(()=>f.submit(req({model:'fable'})),/usage credits/);
  assert.throws(()=>f.submit(req({model:'fable',creditModelApproved:false})),/usage credits/);
  const fable=f.submit(req({model:'fable',creditModelApproved:true}));assert.equal(f.b.metadata(fable.id).creditModelApproved,true);
  assert.throws(()=>f.submit(req({model:'sonnet',creditModelApproved:true})),/only/);
  assert.equal(f.calls.length,0);
});
test('non-subscription or unknown provider auth fails before model call without identifiers or credentials',async t=>{
  for(const [authMethod,apiProvider] of [['api_key','firstParty'],['oauth_token','firstParty'],['claude.ai','thirdParty'],[undefined,'firstParty'],['claude.ai',undefined]]){
    const f=fixture(t,()=>({code:0,reason:null,out:JSON.stringify({loggedIn:true,authMethod,apiProvider,email:'owner@example.invalid',identifier:'not billing output'})}));
    const j=f.submit();await f.b.work(j.id,{dispatchNext:false});
    assert.equal(f.b.status(j.id).state,'failed');assert.match(f.b.status(j.id).error,/first-party subscription/);assert.equal(f.calls.length,1);
    assert.equal(f.b.metadata(j.id).neverProviderStarted,true);assert.ok(!JSON.stringify(f.b.status(j.id)).includes('example.invalid'));
  }
});
test('provider rate limit and local cancellation preserve both pause and cancelled terminal state',async t=>{
  let f,j;
  f=fixture(t,(exe,args)=>{if(args[0]==='auth')return ok;f.b.cancel(j.id);return {code:1,reason:null,out:JSON.stringify({type:'error',error:{type:'rate_limit_error'}})};},1);
  j=f.submit(req(),true);const later=f.submit(req(),true);
  await f.b.work(j.id);assert.equal(f.b.status(j.id).state,'cancelled');assert.equal(f.b.metadata(j.id).providerLimitObserved,true);assert.equal(f.b.health().paused.job,j.id);
  assert.equal(f.b.status(later.id).state,'queued');assert.equal(f.b.health().slots.length,0);assert.deepEqual(f.launches,[j.id]);
});
test('confirmed pre-spawn model CLI error after auth releases exact previous claim and allows fresh approval',async t=>{
  let failSpawn=false;const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:failSpawn?{code:null,reason:'spawn',out:'',stderr:''}:answer(args.at(-3)));
  const a=f.submit();await f.b.work(a.id,{dispatchNext:false});failSpawn=true;
  const b=f.submit(req({resume:a.id}));await f.b.work(b.id,{dispatchNext:false});
  assert.equal(f.b.status(b.id).state,'failed');assert.equal(f.b.metadata(b.id).neverProviderStarted,true);assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);
  failSpawn=false;const c=f.submit(req({resume:a.id,task:'new approval after local spawn fail'}));await f.b.work(c.id,{dispatchNext:false});assert.equal(c.session,a.session);assert.equal(f.b.status(c.id).state,'complete');
});
test('job directory reserved before exact predecessor claim; materialized payload tamper fails proven pre-provider',async t=>{
  const f=fixture(t),a=f.submit();await f.b.work(a.id,{dispatchNext:false});
  const r=req({resume:a.id});const original=fs.writeFileSync;let observed=false;
  fs.writeFileSync=(target,data,opts)=>{if(target===f.b.file(a.id,'resume-claim')){assert.equal(data,r.requestId);assert.ok(fs.existsSync(path.join(f.b.jobs,r.requestId)));observed=true;}return original(target,data,opts);};
  let b;try{b=f.submit(r);}finally{fs.writeFileSync=original;}
  assert.equal(observed,true);const originalPayload=fs.readFileSync(f.b.file(b.id,'input.json'),'utf8');
  fs.writeFileSync(f.b.file(b.id,'input.json'),originalPayload.replace('Review this synthetic snippet.','Different unapproved source.'));
  await f.b.work(b.id,{dispatchNext:false});
  assert.equal(f.b.status(b.id).state,'failed');assert.match(f.b.status(b.id).error,/integrity/);assert.equal(f.b.metadata(b.id).neverProviderStarted,true);
  assert.equal(f.calls.length,2);assert.equal(fs.existsSync(f.b.file(a.id,'resume-claim')),false);
  const n=f.submit(req());const meta=f.b.metadata(n.id);fs.writeFileSync(f.b.file(n.id,'job.json'),JSON.stringify({...meta,effort:'max'}));await f.b.work(n.id,{dispatchNext:false});assert.equal(f.b.status(n.id).state,'failed');assert.equal(f.calls.length,2);
});
test('practical text extensions and precise credential-name guard; local preview reports selected bytes and no raw contents',async t=>{
  const f=fixture(t);
  const files=['tokenizer.cs','bypassFilter.sh','Example.java','build.bat','check.ps1','CMake.cmake','auth.c'];
  for(const name of files)fs.writeFileSync(path.join(f.b.input,name),'code only', 'utf8');
  fs.writeFileSync(path.join(f.b.input,'credentials.json'),'{}');fs.writeFileSync(path.join(f.b.input,'auth.json'),'{}');
  fs.writeFileSync(path.join(f.b.input,'snippet.json'),'{"password":"example-only"}');
  const p=f.b.preview(req({scopeApproved:false,files}));assert.equal(p.valid,true);assert.equal(p.networkCalled,false);
  assert.deepEqual(p.selected,files.map(name=>({name,bytes:9})));assert.ok(!JSON.stringify(p).includes('code only'));assert.equal(f.b.health().jobs.length,0);
  for(const bad of ['credentials.json','auth.json','snippet.json','../bad.txt','unknown.txt']){const x=f.b.preview(req({files:[bad]}));assert.equal(x.valid,false);assert.equal(x.networkCalled,false);assert.ok(!JSON.stringify(x).includes('example-only'));assert.throws(()=>f.submit(req({files:[bad]})));}
  assert.equal(f.calls.length,0);
  const j=f.submit(req({files}));await f.b.work(j.id,{dispatchNext:false});assert.equal(f.b.status(j.id).state,'complete');
});
test('explicit accepted effort change can resume same model, omitted next effort inherits earlier rather than implicit default',async t=>{
  const f=fixture(t);const a=f.submit(req({model:'opus',effort:'medium'}));await f.b.work(a.id,{dispatchNext:false});
  const b=f.submit(req({model:'opus',resume:a.id,effort:'high'}));assert.equal(b.effort,'high');assert.equal(b.session,a.session);await f.b.work(b.id,{dispatchNext:false});
  const c=f.submit(req({model:'opus',resume:b.id}));assert.equal(c.effort,'high');assert.equal(c.session,a.session);await f.b.work(c.id,{dispatchNext:false});
  const next=f.submit(req({model:'opus',resume:c.id,effort:'low'}));assert.equal(next.effort,'low');assert.equal(f.b.metadata(next.id).timeoutMs,120000);await f.b.work(next.id,{dispatchNext:false});
  const d=f.submit(req({model:'opus',resume:next.id}));assert.equal(d.effort,'low');assert.equal(d.session,a.session);
});
test('bounded numeric provider usage metadata only, status distinguishes waiting/reserved/provider process from terminal',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:{code:0,reason:null,out:JSON.stringify({type:'result',is_error:false,result:'Synthetic.',session_id:args.at(-3),usage:{input_tokens:5,output_tokens:3,cache_creation_input_tokens:-1,other:'private'},total_cost_usd:0.001})});
  const j=f.submit();assert.equal(f.b.status(j.id).progress,'waiting');f.b.dispatch();assert.equal(f.b.status(j.id).progress,'reserved');await f.b.work(j.id,{dispatchNext:false});
  assert.equal(f.b.status(j.id).progress,'terminal');assert.deepEqual(f.b.result(j.id).providerReportedUsage,{input_tokens:5,output_tokens:3,reported_total_cost_usd:0.001});
});


test('output-only legacy unquoted credential redaction remains conservative while retaining useful review text',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:answer(args.at(-3),'Useful analysis before examples: password=abcdefghijkl; access_token=abc.def.ghi.123; and after examples, fix the validation.'));
  const j=f.submit();await f.b.work(j.id,{dispatchNext:false});
  assert.equal(f.b.status(j.id).state,'complete');
  const r=f.b.result(j.id);assert.equal(r.redacted,true);
  assert.equal(r.result,'Useful analysis before examples: [REDACTED]; [REDACTED]; and after examples, fix the validation.');
  const raw=fs.readFileSync(f.b.file(j.id,'result.json'),'utf8');
  assert.equal(raw.includes('abcdefghijkl'),false);assert.equal(raw.includes('abc.def.ghi.123'),false);
});


test('output broad unquoted branch redacts full credential before narrower shared detector can leak a dotted suffix',async t=>{
  const f=fixture(t,(exe,args)=>args[0]==='auth'?ok:answer(args.at(-3),'Useful review. Finding: access_token=abcdefghijklmnop1.abcd.efgh; then fix the validation.'));
  const j=f.submit();await f.b.work(j.id,{dispatchNext:false});assert.equal(f.b.status(j.id).state,'complete');
  const r=f.b.result(j.id);assert.equal(r.redacted,true);assert.equal(r.result,'Useful review. Finding: [REDACTED]; then fix the validation.');
  const raw=fs.readFileSync(f.b.file(j.id,'result.json'),'utf8');assert.ok(!raw.includes('abcdefghijklmnop1'));assert.ok(!raw.includes('.abcd.efgh'));
});
