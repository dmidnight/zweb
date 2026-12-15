// A private field record. No authority over the deployment or review decision.
import {constants,openSync,closeSync,fstatSync,readFileSync,writeFileSync} from 'node:fs'
import {resolve} from 'node:path'
import {isIP} from 'node:net'
import {verify} from '../packages/identity/index.ts'
import {parseExport} from '../apps/verifier/index.ts'

const profile='zweb.network-field/1'
const digest=(bytes:Uint8Array)=>'sha256:'+new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
function check(ok:unknown,why:string):asserts ok {
  if(!ok)throw Error(why)
}
function fields(v:unknown,names:string[]):asserts v is Record<string,unknown>{
  check(v && typeof v==='object' && !Array.isArray(v) && Object.keys(v).length===names.length &&
    names.every(name=>Object.hasOwn(v,name)),'Unexpected fields')
}
export function plan(v:unknown){
  fields(v,['overlay','did','head','seeds'])
  const {overlay,did,head,seeds}=v
  check(typeof overlay==='string' && /^[a-zA-Z0-9_-]{1,32}$/.test(overlay),'Invalid overlay')
  check(typeof did==='string' && /^did:zweb:solo:I[A-P][\w-]{42}$/.test(did) &&
    typeof head==='string' && /^I[A-P][\w-]{42}$/.test(head),'Expected a DID and controller head pin')
  check(Array.isArray(seeds) && seeds.length>=2 && seeds.length<=8,'Expected two to eight approved seeds')
  const targets=seeds.map((address:unknown)=>{
    check(typeof address==='string','Invalid address')
    const m=/^\/ip([46])\/([a-fA-F0-9:.]+)\/(tcp|udp)\/([1-9]\d{0,4})(\/quic-v1)?\/p2p\/([1-9A-HJ-NP-Za-km-z]{32,100})$/.exec(address)
    check(m && isIP(m[2])===Number(m[1]) && Number(m[4])<=65535 &&
      (m[3]==='udp')===!!m[5],'Expected IP TCP or QUIC peer address')
    return {address,peer:m[6]}
  })
  check(new Set(targets.map(t=>t.peer)).size===targets.length,'Duplicate peer')
  return {overlay,did,head,targets}
}
type Plan=ReturnType<typeof plan>
export function replies(p:Plan,reply:unknown){
  fields(reply,['overlay','did','head','routes','freshness'])
  check(reply.overlay===p.overlay && reply.did===p.did && reply.head===p.head &&
    reply.freshness==='unknown' && Array.isArray(reply.routes) && reply.routes.length===p.targets.length,
    'Mismatched discovery report')
  return reply.routes.map((route:unknown,i:number)=>{
    fields(route,['seedPeer','matchingReplies'])
    const {seedPeer,matchingReplies}=route
    check(seedPeer===p.targets[i].peer && typeof matchingReplies==='number' &&
      Number.isSafeInteger(matchingReplies) && matchingReplies>0,'Unexpected seed or missing remote response')
    return {seedPeer,matchingReplies}
  })
}
export function continuity(p:Plan,before:unknown,history:unknown,now:number){
  fields(before,['profile','stage','started','finished','verifier','plan','reply'])
  const {started,finished,verifier,reply}=before
  check(before.profile===profile && before.stage==='baseline' &&
    typeof started==='number' && Number.isSafeInteger(started) && started>0 &&
    typeof finished==='number' && Number.isSafeInteger(finished) && started<=finished && finished<=now &&
    typeof verifier==='string' && /^sha256:[0-9a-f]{64}$/.test(verifier),'Invalid baseline')
  const original=plan(before.plan)
  replies(original,reply)
  check(original.did===p.did && original.overlay===p.overlay && original.head!==p.head,
    'Require rotation of the same DID on the same overlay')
  const oldPeers=new Set(original.targets.map(t=>t.peer))
  check(p.targets.every(t=>!oldPeers.has(t.peer)),'Original route reused')
  const current=verify(history,original.head)
  check(current.did===p.did && current.head===p.head,'Expected a signed extension ending at the new pin')
}
function read(path:string,limit=4*1024*1024){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const stat=fstatSync(fd)
    check(stat.isFile() && stat.size>0 && stat.size<=limit,'Expected a bounded, nonempty regular file')
    const bytes=readFileSync(fd)
    check(bytes.length===stat.size,'Input changed during read')
    return bytes
  }finally{closeSync(fd)}
}
const decode=(bytes:Buffer)=>parseExport(new TextDecoder('utf8',{fatal:true}).decode(bytes))
function run(args:string[]){
  const [stage,input,out,prior,pin,bundle,outage]=args
  check((stage==='baseline' && args.length===3) || (stage==='rotated' && args.length===7),
    'Usage: baseline PLAN NEW_FILE | rotated PLAN NEW_FILE BASELINE BASELINE_SHA256 PUBLIC_HISTORY OUTAGE_EVIDENCE')
  const request=decode(read(input,16384))
  const p=plan(request)
  const binary=resolve(import.meta.dir,'../crates/discovery/target/release/examples/verify_peer')
  const verifier=digest(read(binary,256*1024*1024))
  let links
  if(stage==='rotated'){
    const raw=read(prior,65536)
    check(digest(raw)===pin,'Baseline digest mismatch')
    const history=read(bundle)
    continuity(p,decode(raw),decode(history),Date.now())
    links={baseline:pin,history:digest(history),outage:digest(read(outage))}
  }
  const started=Date.now()
  const child=Bun.spawnSync([binary,p.overlay,p.did,p.head,...p.targets.map(t=>t.address)],
    {stdin:'ignore',timeout:(p.targets.length*30+15)*1000,env:{TMPDIR:Bun.env.TMPDIR}})
  check(child.success,'Cold route verification failed or timed out')
  const reply=decode(child.stdout)
  replies(p,reply)
  const record={profile,stage,started,finished:Date.now(),verifier,plan:request,reply,links}
  const bytes=Buffer.from(JSON.stringify(record)+'\n')
  writeFileSync(out,bytes,{mode:0o600,flag:'wx'})
  console.log(digest(bytes))
}
if(import.meta.main){
  try{run(Bun.argv.slice(2))}
  catch(e){console.error(e instanceof Error?e.message:'Network field drill failed');process.exitCode=1}
}
