// Offline review receiver. No kernel or service dependency.
import {acceptReview} from './continuation.ts'
import {archiveLimit,fingerprint,open,recipient} from './archive.ts'
import {closeSync,constants,fstatSync,fsyncSync,openSync,readSync,writeFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import type {Adoption} from './index.ts'
import type {Data} from '../types.ts'
import {verifyPasskeys} from '../../apps/verifier/passkey.ts'
import {parseExport} from '../../apps/verifier/index.ts'

type ReviewBook={
  realm:string,head:string,
  state:{adoption:Adoption,cases:{items:{id:string,status:string,revision:number}[]}},
  events:{body:{time:string,command:{type:string,destination?:string,manifest?:unknown}}}[]
}
function check(ok:unknown,message:string):asserts ok {if(!ok)throw Error(message)}
function sorted(v:unknown):unknown{
  if(Array.isArray(v))return v.map(sorted)
  if(v&&typeof v==='object')return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted((v as Data)[k])]))
  return v
}
function hash(v:unknown){return 'sha256:'+createHash('sha256').update(JSON.stringify(sorted(v))).digest('hex')}

// Opening an envelope establishes confidentiality only. The independent
// journal, actor and checkpoint checks below must precede any assignment.
export async function unpack(input:unknown,seed:Uint8Array,target:string):Promise<ReviewBook>{
  const archive=parseExport(await open(input,seed,target,'exit')) as {book?:ReviewBook}
  check(archive?.book && Array.isArray(archive.book.events),'Invalid transfer archive.')
  return archive.book
}

export function reconcile(book:ReviewBook,target:string){
  const {adoption}=book.state
  const closing=book.events.at(-1)
  check(closing,'Empty export.')
  const terminal=closing.body.command
  check(adoption?.exit?.status==='sealed'&&terminal.type==='adopt.seal'&&terminal.destination===target&&
    adoption.exit.destination===target&&adoption.realm===book.realm&&book.realm!==target,'Missing terminal fence for the intended recipient.')
  const sources=adoption.batches.filter(b=>b.status==='active')
  const manifest=sources.map(b=>({source:b.source,digest:hash(b)}))
  check(hash(manifest)===hash(terminal.manifest),'Mismatch in admitted source manifest.')
  const duties=sources.flatMap(b=>b.objects.map(row=>{
    const paid=b.receipts.find(r=>r.key===row.key)
    return {source:b.source,key:row.key,deadline:row.deadline,hold:row.hold,appeal:row.appeal,
      evidence:'unverified',liability:row.obligation&&!paid?row.obligation:null,priorReceipt:paid??null}
  }))
  const pendingCents=duties.reduce((sum,r)=>sum+(r.liability?.cents??0),0)
  return {cutoff:closing.body.time,sourceRealm:book.realm,targetRealm:target,head:book.head,dispatch:false,duties,pendingCents,
    reviewOnlyCases:book.state.cases.items.map(c=>({id:c.id,status:c.status,revision:c.revision}))}
}

function read(path:string,privateSeed=false){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const info=fstatSync(fd)
    check(info.isFile()&&info.size>0&&info.size<=archiveLimit,'Expected a file up to 32 MiB.')
    if(privateSeed)check(info.size===64&&info.uid===process.getuid?.()&&info.nlink===1&&!(info.mode&0o077),
      'Expected an owner-only 64-byte private seed with no additional links.')
    const bytes=new Uint8Array(info.size+1)
    try{
      let count=0
      while(count<bytes.length){
        const n=readSync(fd,bytes,count,bytes.length-count,null)
        if(!n)break
        count+=n
      }
      check(count===info.size,'File size changed during read.')
      if(privateSeed)check(bytes.some(Boolean),'Invalid private seed.')
      return bytes.subarray(0,count)
    }catch(e){bytes.fill(0);throw e}
  }finally{closeSync(fd)}
}
function readJson(path:string){
  return parseExport(new TextDecoder('utf-8',{fatal:true}).decode(read(path)))
}
async function keygen(target:string,path:string){
  const seed=crypto.getRandomValues(new Uint8Array(64))
  try{
    const invite=recipient(seed,target)
    const pin=await fingerprint(invite)
    const fd=openSync(path,'wx',0o600)
    try{
      writeFileSync(fd,seed)
      fsyncSync(fd)
    }finally{closeSync(fd)}
    return {recipient:invite,fingerprint:pin}
  }finally{seed.fill(0)}
}
async function main(args:string[]){
  check(process.platform!=='win32'&&typeof process.getuid==='function'&&constants.O_NOFOLLOW,'A POSIX filesystem is required.')
  if(args[0]==='keygen'){
    check(args.length===3,'Usage: bun packages/adoption/receive.ts keygen targetRealm private.seed')
    return keygen(args[1],args[2])
  }
  check(args.length===5||args.length===7,'Usage: bun packages/adoption/receive.ts archive.json https://source.example targetRealm pins.json private.seed [assignment.json directory]')
  const [archive,origin,target,pinsFile,seedFile,requestFile,directory]=args
  const pins=readJson(pinsFile) as Data
  check(pins.fingerprint&&pins.head&&pins.actors,'Supply independent service, head and actor pins.')
  const input=readJson(archive)
  const seed=read(seedFile,true)
  let book:ReviewBook
  try{book=await unpack(input,seed,target)}finally{seed.fill(0)}
  await verifyPasskeys(book,origin,pins)
  const report=reconcile(book,target)
  return requestFile?acceptReview(report,readJson(requestFile),directory):report
}

if(import.meta.main){
  try{
    console.log(JSON.stringify(await main(process.argv.slice(2)),null,2))
  }catch(e){console.error(e instanceof Error?e.message:String(e));process.exitCode=1}
}
