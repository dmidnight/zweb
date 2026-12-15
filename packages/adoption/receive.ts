// Offline review receiver. No kernel or service dependency.
import {acceptReview} from './continuation.ts'
import {readFileSync,statSync} from 'node:fs'
import {createDecipheriv,pbkdf2Sync,createHash} from 'node:crypto'
import type {Adoption} from './index.ts'
import type {Data} from '../types.ts'
import {verifyPasskeys} from '../../apps/verifier/passkey.ts'
import {parseExport} from '../../apps/verifier/index.ts'

type ReviewBook={
  realm:string,head:string,
  state:{adoption:Adoption,cases:{items:{id:string,status:string,revision:number}[]}},
  events:{body:{time:string,command:{type:string,destination?:string,manifest?:unknown}}}[]
}
type Archive={profile:string,iterations:number,kdf:string,algorithm:string,iv:string,salt:string,ciphertext:string}
function check(ok:unknown,message:string):asserts ok {if(!ok)throw Error(message)}
function sorted(v:unknown):unknown{
  if(Array.isArray(v))return v.map(sorted)
  if(v&&typeof v==='object')return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted((v as Data)[k])]))
  return v
}
function hash(v:unknown){return 'sha256:'+createHash('sha256').update(JSON.stringify(sorted(v))).digest('hex')}

export function unpack(input:unknown,password:string):ReviewBook{
  const doc=input as Archive
  check(doc.profile==='handover-review/1'&&doc.iterations===600000&&doc.kdf==='PBKDF2-SHA-256'&&doc.algorithm==='AES-256-GCM','Invalid archive profile.')
  const salt=Buffer.from(doc.salt,'base64'),iv=Buffer.from(doc.iv,'base64'),data=Buffer.from(doc.ciphertext,'base64')
  check(salt.length===16&&iv.length===12&&data.length>16,'Invalid ciphertext.')
  const key=pbkdf2Sync(password,salt,doc.iterations,32,'sha256')
  try{
    const cipher=createDecipheriv('aes-256-gcm',key,iv)
    cipher.setAAD(Buffer.from(doc.profile))
    cipher.setAuthTag(data.subarray(-16))
    const packageBytes=Buffer.concat([cipher.update(data.subarray(0,-16)),cipher.final()])
    const archive=parseExport(new TextDecoder('utf-8',{fatal:true}).decode(packageBytes)) as {book?:ReviewBook}
    check(archive?.book && Array.isArray(archive.book.events),'Invalid transfer archive.')
    return archive.book
  }finally{key.fill(0)}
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

if(import.meta.main){
  try{
    const [, ,archive,origin,target,pinsFile,requestFile,directory]=process.argv
    check(pinsFile,'Usage: bun packages/adoption/receive.ts archive.json https://source.example targetRealm pins.json [assignment.json directory] < passphrase-file')
    check(statSync(archive).size<=32*1024*1024,'Archive too large.')
    const pins=parseExport(readFileSync(pinsFile,'utf8')) as Data
    check(pins.fingerprint&&pins.head&&pins.actors,'Supply independent service, head and actor pins.')
    const book=unpack(parseExport(readFileSync(archive,'utf8')),readFileSync(0,'utf8').replace(/\r?\n$/,''))
    await verifyPasskeys(book,origin,pins)
    const report=reconcile(book,target)
    const result=requestFile?acceptReview(report,parseExport(readFileSync(requestFile,'utf8')),directory):report
    console.log(JSON.stringify(result,null,2))
  }catch(e){console.error(e instanceof Error?e.message:String(e));process.exitCode=1}
}
