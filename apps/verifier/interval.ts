#!/usr/bin/env bun
// Detached, exclusive-seat replay. All roots, the decision and comparison
// checkpoint come from the verifier, never from the object being verified.
import {createHash,createPublicKey,verify} from 'node:crypto'
import {readFileSync,statSync} from 'node:fs'

import {parseExport} from './index.ts'
import {canonical,fingerprint as digest} from './witness.ts'

type Stamp={earliest:number,latest:number}
type Binding={appointment:string,actor:string,epoch:number,generation:number}
type Change={type:string,binding:Binding,start:number,end:number,generation:number}
type State={active:Change|null,generation:number,epoch:number,used:Set<string>,suspended:boolean}
type Key=import('node:crypto').KeyObject
type Envelope={body:Record<string,unknown>,signature:string}
type Claim={scope:{realm:string},binding:Binding,index:number,action:string}
type Trust={authority:JsonWebKey,witness:JsonWebKey,status:JsonWebKey,query:Claim,cutoff:Stamp,root:string,size:number}
type Evidence=Partial<Record<'checkpoint'|'complete'|'historical'|'current',Envelope>> & {receipts:Envelope[]}
const validDigest=(x:unknown)=>typeof x==='string'&&/^sha256:[0-9a-f]{64}$/.test(x)
const id=(x:unknown)=>typeof x==='string'&&/^[a-zA-Z0-9._:-]{1,256}$/.test(x)
const int=(x:unknown):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>=0
const object=(x:unknown):x is Record<string,unknown>=>x!==null&&typeof x==='object'&&!Array.isArray(x)
const exact=(x:unknown,keys:string):x is Record<string,unknown>=>object(x)&&Object.keys(x).sort().join(' ')===keys.split(' ').sort().join(' ')&&
  keys.split(' ').every(k=>Object.hasOwn(x,k))
function check(ok:unknown,reason:string,exit=1):asserts ok{
  if(!ok)throw Object.assign(Error(reason),{exit})
}
const sha=(bytes:Uint8Array)=>createHash('sha256').update(bytes).digest()
// RFC 9162 tree over ordered, zero-based group commitments.
export function intervalRoot(realm:string,receipts:unknown[]){
  const leaves=receipts.map((receipt,index)=>sha(Buffer.concat([Buffer.of(0),
    canonical({realm,index,digest:digest(receipt)})])))
  function root(i:number,n:number):Buffer{
    if(n===1)return leaves[i]
    const k=2**Math.floor(Math.log2(n-1))
    return sha(Buffer.concat([Buffer.of(1),root(i,k),root(i+k,n-k)]))
  }
  check(leaves.length>0,'Missing genesis',2)
  return 'sha256:'+root(0,leaves.length).toString('hex')
}
function signed(envelope:Envelope|undefined,key:Key,kind:string){
  check(envelope,kind+' withheld',2)
  check(exact(envelope,'body signature')&&object(envelope.body)&&typeof envelope.signature==='string',kind+' malformed')
  const bytes=Buffer.from(envelope.signature,'base64url')
  check(bytes.length===64&&bytes.toString('base64url')===envelope.signature&&
    verify(null,canonical(envelope.body),key,bytes),kind+' signature mismatch')
  return envelope.body
}
function key(jwk:JsonWebKey){
  check(exact(jwk,'kty crv x')&&jwk.kty==='OKP'&&jwk.crv==='Ed25519'&&
    typeof jwk.x==='string'&&Buffer.from(jwk.x,'base64url').toString('base64url')===jwk.x,'Invalid external public key',3)
  return createPublicKey({key:jwk,format:'jwk'})
}
function window(x:unknown):x is Stamp{
  return exact(x,'earliest latest')&&int(x.earliest)&&int(x.latest)&&x.earliest<=x.latest
}
const scope=(x:unknown)=>exact(x,'realm seat duty unit policy')&&[x.realm,x.seat,x.duty,x.unit].every(id)&&validDigest(x.policy)
const identity=(x:unknown):x is Binding=>exact(x,'appointment actor epoch generation')&&id(x.appointment)&&id(x.actor)&&int(x.epoch)&&int(x.generation)
function verdict(state:State,wanted:Binding,time:Stamp){
  const a=state.active
  if(!a||state.suspended||digest(a.binding)!==digest(wanted))return 'denied'
  if(time.latest<a.start||time.earliest>=a.end)return 'denied'
  if(time.earliest<a.start||time.latest>=a.end)return 'unknown'
  return 'eligible'
}
function change(state:State,event:Change){
  const {type}=event
  if(type==='tick'){
    check(exact(event,'type'),'Unexpected tick metadata')
    return
  }
  if(type==='appoint'){
    check(exact(event,'type binding start end')&&identity(event.binding)&&int(event.start)&&int(event.end)&&event.end>event.start,'Invalid appointment')
    check(!state.active && !state.used.has(event.binding.appointment) &&
      event.binding.generation===state.generation && event.binding.epoch===state.epoch+1,'Overlapping or stale appointment')
    state.used.add(event.binding.appointment)
    state.epoch=event.binding.epoch
    state.active=event
    state.suspended=false
    return
  }
  if(type==='restoreFence'){
    check(exact(event,'type generation')&&event.generation===state.generation+1,'Invalid recovery generation')
    state.generation=event.generation
    state.active=null
    state.epoch++
    return
  }
  check(['revoke','vacate','suspend'].includes(type),'Unsupported transition',2)
  check(exact(event,'type binding')&&state.active&&digest(event.binding)===digest(state.active.binding),'Wrong appointment transition')
  state.epoch++
  // A suspended seat must be explicitly vacated before a new appointment.
  if(type==='suspend'){
    check(!state.suspended,'Repeated suspension')
    state.suspended=true
  }else state.active=null
}

function status(envelope:Envelope|undefined,key:Key,request:string,at:number,time:Stamp,mode:string,belief:string){
  if(!envelope)return 'unknown'
  const b=signed(envelope,key,mode+' status')
  check(exact(b,'type request mode at start end status')&&b.type==='web5.seat.status/1'&&
    b.request===request&&b.mode===mode&&b.at===at&&int(b.start)&&int(b.end)&&b.start<b.end&&
    typeof b.status==='string'&&['active','revoked','unknown'].includes(b.status),'Status input mismatch')
  if(time.earliest<b.start||time.latest>=b.end)return 'unknown'
  if(b.status==='revoked')return 'denied'
  return b.status==='active'?belief:'unknown'
}

export function verifyInterval(document:unknown,trust:unknown){
  const evidence=document as Evidence,pins=trust as Trust
  const report={integrity:'unchecked',coverage:'incomplete',authorityThen:'unknown',authorityNow:'unknown',
    freshness:'unknown',witness:'unwitnessed',externalAction:'not evaluated',scope:'single exclusive duty eligibility'}
  try{
    check(exact(pins,'authority witness status query root size cutoff')&&int(pins.size)&&pins.size>0&&
      validDigest(pins.root)&&window(pins.cutoff),'Supply exact external trust inputs',3)
    const {query,cutoff,root,size}=pins
    check(exact(query,'scope binding index action')&&scope(query.scope)&&identity(query.binding)&&
      int(query.index)&&query.index<size&&validDigest(query.action),'Invalid external query',3)
    const keys=[pins.authority,pins.witness,pins.status].map(key)
    check(new Set(keys.map(k=>k.export({format:'jwk'}).x)).size===3,'Separate verification keys required',3)
    const request=digest({query,root,size,cutoff})
    check(evidence?.complete,'Missing signed coverage declaration',2)
    check(object(evidence)&&Object.keys(evidence).every(k=>['complete','checkpoint','historical','current','receipts'].includes(k)),
      'Unrecognized evidence field')
    const {receipts}=evidence
    check(Array.isArray(receipts),'Missing group receipts',2)
    check(receipts.length<=size,'Unexpected tail')
    const checkpoint=signed(evidence.checkpoint,keys[1],'Witness')
    const context=digest(query.scope)
    const complete=signed(evidence.complete,keys[0],'Authority coverage')
    check(exact(complete,'type context start size root through') && complete.type==='web5.seat.coverage/1' &&
      complete.context===context&&complete.root===root&&complete.size===size,'Coverage mismatch')
    check(complete.start===0 && complete.through===cutoff.latest,'Partial authority interval',2)
    check(exact(checkpoint,'type context authority root size through')&&checkpoint.type==='web5.seat.checkpoint/1'&&
      checkpoint.context===context&&checkpoint.authority===digest(pins.authority)&&
      checkpoint.size===size&&checkpoint.root===root,'Checkpoint conflict')
    check(int(checkpoint.through) && checkpoint.through===cutoff.latest,'Checkpoint does not cover cutoff',2)
    report.witness='pinned'
    const state:State={active:null,generation:0,epoch:0,used:new Set(),suspended:false}
    let previous:string|null=null,last=0,then:string|undefined,when:Stamp|undefined
    for(const [index,record] of receipts.entries()){
      const b=signed(record,keys[0],'Group '+index)
      check(exact(b,'type context index previous time events')&&b.type==='web5.seat.group/1'&&
        b.context===context&&int(b.index)&&window(b.time)&&Array.isArray(b.events)&&b.events.length,'Invalid group')
      check(b.index===index,'Discontinuous group sequence',b.index>index?2:1)
      check(b.previous===previous&&b.time.earliest>=last,'Predecessor or clock mismatch')
      last=b.time.latest
      previous=digest(record)
      let approvals=0
      for(const event of b.events){
        check(object(event),'Malformed event')
        if(event.type!=='approve')continue
        check(exact(event,'type action binding')&&identity(event.binding)&&validDigest(event.action),'Invalid approval')
        if(index===query.index){
          check(event.action===query.action&&digest(event.binding)===digest(query.binding),'Decision binding mismatch')
          then=verdict(state,query.binding,b.time)
          when=b.time
          approvals++
        }
      }
      if(index===query.index)check(approvals===1,'Expected one exact decision')
      for(const event of b.events)if(event.type!=='approve')change(state,event)
    }
    check(receipts.length===size,'Missing group suffix',2)
    check(intervalRoot(query.scope.realm,receipts)===root,'Tree commitment mismatch')
    report.integrity='verified'
    report.coverage='contiguous'
    check(cutoff.earliest>=last,'Comparison predates signed history',3)
    const now=verdict(state,query.binding,cutoff)
    check(when && then,'Missing signed approval',2)
    const pastStatus=status(evidence.historical,keys[2],request,query.index,when,'historical',then)
    const currentStatus=status(evidence.current,keys[2],request,size,cutoff,'current',now)
    report.authorityThen=then==='denied'?'denied':pastStatus
    report.authorityNow=now==='denied'?'denied':currentStatus
    if(currentStatus!=='unknown')report.freshness='at supplied cutoff'
    if(report.authorityThen==='denied'||report.authorityNow==='denied')return {...report,exit:1}
    if(report.authorityThen==='unknown'||report.authorityNow==='unknown')return {...report,exit:2}
    return {...report,exit:0}
  }catch(e){
    const exit=e instanceof Error && 'exit' in e && typeof e.exit==='number'?e.exit:1
    if(exit===1)report.integrity='invalid'
    return {...report,reason:String(e instanceof Error ? e.message : e),exit}
  }
}

function read(path:string){
  const stat=statSync(path)
  check(stat.isFile()&&stat.size<=64*1024*1024,'Expected regular file up to 64 MiB',3)
  const bytes=readFileSync(path)
  check(bytes.length<=64*1024*1024,'Expected file up to 64 MiB',3)
  return parseExport(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
}
if(import.meta.main){
  try{
    check(process.argv.length===4,'Usage: bun apps/verifier/interval.ts evidence.json trusted.json',3)
    const result=verifyInterval(read(process.argv[2]),read(process.argv[3]))
    console.log(JSON.stringify(result,null,2))
    process.exitCode=result.exit
  }catch(e){console.error(String(e instanceof Error ? e.message : e));process.exitCode=3}
}
