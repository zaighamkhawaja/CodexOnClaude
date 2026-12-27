import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const root=path.dirname(fileURLToPath(import.meta.url));
const allowed=new Set(['.gitignore','README.md','RUNBOOK.md','SKILL.md','package.json','config.example.json','bridge.mjs','bridge.test.mjs','preflight.mjs','LICENSE']);
const checks=[
  ['personal absolute path',/[A-Z]:[\\/]+Users[\\/]+[A-Za-z0-9._-]+|\/(?:home|Users)\/[A-Za-z0-9._-]+\//i],
  ['literal SHA-256 pin',/\b[0-9a-f]{64}\b/i],
  ['provider credential',/(?:sk-ant-|sk-proj-|ghp_|github_pat_|AKIA)[A-Za-z0-9_-]{12,}/],
  ['private key material',/-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{32,}/],
  ['non-placeholder email',/\b[A-Z0-9._%+-]+@(?!example\.(?:invalid|com|org|net)\b)[A-Z0-9.-]+\.[A-Z]{2,}\b/i]
];
let problems=0;
const found=new Set();
for(const entry of fs.readdirSync(root,{withFileTypes:true})){
  if(entry.name==='.git'&&entry.isDirectory()&&!entry.isSymbolicLink())continue;
  if(!allowed.has(entry.name)){console.error('Unexpected repository entry: review and remove from distribution.');problems++;continue;}
  found.add(entry.name);
  const p=path.join(root,entry.name);
  const stat=fs.lstatSync(p);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1){console.error('Unexpected file type: '+entry.name);problems++;continue;}
  if(stat.size>512*1024){console.error('Unexpected file size: '+entry.name);problems++;continue;}
  const bytes=fs.readFileSync(p);let text;
  try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{console.error('Non-text file: '+entry.name);problems++;continue;}
  if(text.includes('\0')){console.error('Binary data: '+entry.name);problems++;continue;}
  for(const [label,regex] of checks){
    if(regex.test(text)){console.error('Inspect '+entry.name+' for '+label+' (match withheld).');problems++;}
  }
  console.log(entry.name+' '+stat.size+' bytes SHA256 '+crypto.createHash('sha256').update(bytes).digest('hex'));
}
for(const name of allowed)if(!found.has(name)){console.error('Required file missing: '+name);problems++;}
if(problems){console.error('Distribution preflight failed; review flagged files before publication.');process.exitCode=1;}
else console.log('Distribution preflight passed: exact allowed text files, no matched high-confidence sensitive literals. Manual review still required.');
