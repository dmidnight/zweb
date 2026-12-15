// Signed offline cutovers. All transitions are pure, and both sign-offs enter
// the same passkey journal as ordinary work. A transfer never imports grants.
import {p256} from '@noble/curves/p256'
import {sha256} from '@noble/hashes/sha256'
import {initial,apply as transition} from './index.ts'

import type {Actor,Adoption,Batch,Context,Manifest} from './index.ts'
import type {Hash,Command,Data} from '../types.ts'
export type LiveState={
  adoption: Adoption
  designer:{definitions:Context['definitions']}
  cases:NonNullable<Context['cases']>
  work:{missions:{reserved:number,tasks:{lease?:unknown,status:string}[]}[]}
  resources?:{accounts?:{held:number}[],orders?:{status:string}[],receipts?:{status:string}[]}
}
type LiveContext=Omit<Context,'definitions'|'cases'>
type KeyEntry={kid:string,publicKey:JsonWebKey,transition?:Receipt}
type Receipt={signature:string,body:Data,publicKey?:JsonWebKey,keyHistory?:KeyEntry[]}

function demand(ok:unknown,m:string):asserts ok {if(!ok)throw Error(m)}
const pin=(v:unknown):v is string=>typeof v==='string'&&/^sha256:[a-f0-9]{64}$/.test(v)
const member=(a:Actor|undefined,r:string):a is Actor=>a?.kind==='person'&&a.roles.includes(r)&&!a.suspended&&!a.revoked
const bytes=(v:string)=>Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
function canonical(v:unknown):unknown{
  if(Array.isArray(v))return v.map(canonical)
  if(v&&typeof v==='object')return Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical((v as Data)[k])]))
  return v
}
export function validateSignature(raw:unknown,expected:unknown,hash:Hash){
  const receipt=raw as Receipt
  const {publicKey:k,signature,body}=receipt??{}
  demand(pin(expected)&&hash(k)===expected&&k?.kty==='EC'&&k.crv==='P-256'&&k.x&&k.y&&!k.d,'Wrong source signing key.')
  const digest=sha256(new TextEncoder().encode(JSON.stringify(canonical(body))))
  demand(p256.verify(bytes(signature),digest,Uint8Array.of(4,...bytes(k.x),...bytes(k.y)),{lowS:false}),'Invalid source signature.')
  return body
}

export function init<T extends object>(state:T,_user:unknown,{realm}:{realm?:string}={}):asserts state is T&{adoption:Adoption}{
  Object.assign(state,{adoption:{...initial(),realm,exit:null}})
}
export function guard(state:{adoption?:Adoption},cmd:{type:string},_ctx?:unknown){
  const exit=state.adoption?.exit
  if(exit?.status==='sealed')throw Error('Writer permanently fenced by signed exit.')
  if(exit&&!['adopt.cancel','adopt.seal'].includes(cmd.type))throw Error('Writer paused pending exit approval.')
}
function ready(state:LiveState){
  demand(!state.work.missions.some(m=>m.reserved || m.tasks.some(t=>t.lease || t.status==='uncertain')),
    'Reconcile outstanding worker leases and reservations before exit.')
  demand(!state.cases.items.some(c=>c.effects.some(e=>!['confirmed','cancelled'].includes(e.status))),
    'Resolve in-flight effects before exit.')
  demand(!(state.resources?.accounts??[]).some(a=>a.held>0) &&
    !(state.resources?.orders??[]).some(o=>!['settled','cancelled'].includes(o.status)) &&
    !(state.resources?.receipts??[]).some(r=>['pending','disputed'].includes(r.status)),
    'Resolve outstanding treasury orders, disputes and holds before exit.')
  demand(!state.adoption.batches.some(b=>['staged','fenced'].includes(b.status)),'Resolve staged sources before exit.')
}
export function manifest(state:Pick<LiveState,"adoption">,hash:Hash){
  const records=state.adoption.batches.filter(b=>b.status==='active')
  return records.map(batch=>({source:batch.source,digest:hash(batch)}))
}
export function sourceBody(batch:Pick<Batch,"source"|"snapshot"|"cutoff">,realm:string){
  return {type:'web5.source-stop/1',destination:realm,source:batch.source,snapshot:batch.snapshot,cutoff:batch.cutoff,stopped:true}
}
function importBatch(state:LiveState,cmd:Command,ctx:LiveContext){
  const a=state.adoption
  demand(member(ctx.actor,'owner'),'Owner approval required.')
  const receipt=cmd.receipt as Receipt
  demand(pin(cmd.pin),'Wrong source signing key.')
  let key=receipt?.publicKey,expected=cmd.pin
  if(receipt?.keyHistory){
    const [root,...chain]=receipt.keyHistory
    demand(root?.kid===cmd.pin&&ctx.hash(root.publicKey)===cmd.pin,'Invalid transfer root.')
    key=root.publicKey
    for(const {publicKey,kid,transition} of chain){
      const body=validateSignature({...transition,publicKey:key},expected,ctx.hash)
      demand(ctx.hash(body)===ctx.hash({type:'web5.rotate.v1',purpose:'journal',previousKid:expected,kid,publicKey})&&ctx.hash(publicKey)===kid,'Invalid rotation chain.')
      expected=kid
      key=publicKey
    }
    demand(expected===receipt.body.signingKid,'Wrong final generation.')
  }
  const last=validateSignature({...receipt,publicKey:key},expected,ctx.hash)
  const sealed=last.command as {type:string,destination:string,manifest:Manifest}
  demand(pin(cmd.head)&&ctx.hash(last)===cmd.head,'Final cutoff differs from trusted receipt.')
  demand(sealed?.type==='adopt.seal'&&sealed.destination===a.realm&&typeof last.realm==="string"&&last.realm!==a.realm&&typeof last.time==="string"&&last.time<=ctx.now,
    'A signed final cutoff addressed to this realm is required.')
  const src=cmd.batch as Batch
  demand(src?.status==='active'&&src.admitted&&Array.isArray(sealed.manifest)&&sealed.manifest.some(row=>row.source===src.source&&row.digest===ctx.hash(src)),
    'Batch does not match final signed manifest.')
  demand(!a.batches.some(b=>b.source===src.source&&b.status!=='discarded'),'Source already present.')
  const def=state.designer.definitions.find(d=>d.object===src.process)
  demand(def&&src.lock===ctx.hash(def),'Publish and validate the matching destination definition first.')
  // Preserve reconciled operations but detach case IDs and prior authority.
  a.batches.push({...structuredClone(src),id:ctx.id,revision:1,status:'staged',links:[],
    migrated:{realm:last.realm,generation:src.admitted.writerGeneration,links:src.links,head:ctx.hash(last)},
    staged:{id:ctx.id,by:ctx.actor.id,controller:ctx.actor.controller,at:ctx.now},admitted:null,stopped:null,sourcePin:cmd.pin})
}

export function apply(state:LiveState,cmd:Command,ctx:LiveContext){
  if(!cmd.type.startsWith('adopt.'))return false
  guard(state,cmd)
  const {actor,id,now,hash}=ctx
  const a=state.adoption
  demand(a?.realm,'Handover is unavailable for this workspace.')
  switch(cmd.type){
    case 'adopt.exit': {
      demand(member(actor,'owner'),'Owner approval required.')
      demand(typeof cmd.destination==='string'&&/^[a-zA-Z0-9_-]{8,128}$/.test(cmd.destination)&&cmd.destination!==a.realm,'Choose a different receiving realm.')
      demand(ctx.actors.some(p=>member(p,'reconciler')&&p.controller!==actor.controller),'Enroll an independent reconciler first.')
      ready(state)
      a.exit={status:'paused',destination:cmd.destination,by:actor.id,controller:actor.controller,id,at:now,manifest:manifest(state,hash)}
      break
    }
    case 'adopt.cancel':
      demand(a.exit?.status==='paused'&&member(actor,'owner')&&a.exit.id===cmd.proposal,'Current owner and paused transfer required.')
      a.exit=null
      break
    case 'adopt.seal': {
      const x=a.exit
      demand(x?.status==='paused'&&member(actor,'reconciler')&&actor.controller!==x.controller,'Independent reconciler required.')
      demand(ctx.actors.some(p=>p.id===x.by&&member(p,'owner')),'Founding approval no longer current.')
      demand(cmd.proposal===x.id&&cmd.destination===x.destination&&hash(cmd.manifest)===hash(x.manifest)
        &&hash(cmd.manifest)===hash(manifest(state,hash)),'Review the exact transfer packet.')
      ready(state)
      Object.assign(x,{status:'sealed',witness:actor.id,sealedAt:now,sealId:id})
      break
    }
    case 'adopt.receive':
      importBatch(state,cmd,ctx)
      break
    default: {
      const batch=a.batches.find(b=>b.id===cmd.batchId)
      if(cmd.type==='adopt.stage'){
        demand(pin(cmd.sourcePin),'Pin the source public key fingerprint.')
        demand((cmd.snapshot as Data)?.process!=='process-change','Use a published business process.')
      }else if(cmd.type==='adopt.stop'){
        demand(batch&&cmd.sourcePin===batch.sourcePin,'Independently verify the source signing fingerprint.')
        if(!batch.migrated){
          const body=validateSignature(cmd.receipt,batch.sourcePin,hash)
          demand(hash(body)===hash(sourceBody(batch,a.realm)),'Source-stop receipt does not bind this snapshot and destination.')
        }
      }
      transition(a,cmd,{...ctx,cases:state.cases,definitions:state.designer.definitions})
      if(cmd.type==='adopt.stage'&&pin(cmd.sourcePin))a.batches.at(-1)!.sourcePin=cmd.sourcePin
    }
  }
  return true
}
