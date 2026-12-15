#!/usr/bin/env bun
// No server imports. The verifier takes its expected origin and optional
// credential bindings from a separate trust channel.
import { createHash } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { verify, validKey } from '../../packages/pq/index.ts'

import { verifyAuthenticationResponse } from '@simplewebauthn/server'
import { verifyWitness, fingerprint as witnessPin } from './witness.ts'
import { parseExport, verifyExport } from './index.ts'

type Dict=Record<string,unknown>
type Actors=Record<string,string[]>
type Members=Map<string,string[]>
type Proof={type:string,userId:string,digest:string,origin:string,rpID:string,nonce:string,challenge:string,
  requestId:string,devicePublicKey:string,deviceSignature:string,
  credentialId:string,publicKey:string,assertion:Parameters<typeof verifyAuthenticationResponse>[0]['response'],
  expiresAt:string,signature:string}
type Packet={id:string,name:string,origin:string,expiresAt:string,participants:{id:string,seat:string}[]}
type Formation={packet:Packet,digest:string,consents:{actor:string,at:string,proof:Proof}[]}
type Command=Dict & {type:string,selfManaged?:boolean,formation:Formation,roles:string[],name:string,tokenHash:string,
  userId:string,controller:string,parent?:string,grantId:string,publicKey:string,expiresAt:string,scope:Record<string,string[]>,
  id:string,from:string,to:string,successors:string[]}
type Grant=Command & {issuer:string,seq:number,revoked?:boolean}
type EventBody={id:string,seq:number,realm:string,actor:string,proof:Proof,command:Command,time:string,previous:string,signingKid?:string}
type Request={path:string,input:Dict}
type Book=Parameters<typeof verifyWitness>[0] & {state:{live:boolean},events:{body:EventBody,digest:string}[],keyHistory?:{kid:string}[]}
type Pins={actors?:Actors,head?:string,fingerprint?:string,witness?:string}
type RecordAssertion=(seq:number,actor:string,proof:Proof,request:Request)=>Promise<unknown>
function ensure(ok:unknown, message:string):asserts ok {
  if (!ok) throw Error(message)
}
const sha = (bytes:Uint8Array|string) => createHash('sha256').update(bytes)
const hash = (bytes:Uint8Array|string) => 'sha256:' + sha(bytes).digest('hex')
const digest = (value:unknown) => typeof value==='string' && /^sha256:[a-f0-9]{64}$/.test(value)
const object = (v:unknown):v is Dict => v!==null && typeof v==='object' && !Array.isArray(v)
const ordered = (value:unknown) => JSON.stringify(value, (_,v) => object(v)
  ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v)

function bytes(value:unknown) {
  ensure(typeof value==='string' && value.length && value.length<=65536,'Malformed base64url field')
  const buffer=Buffer.from(value,'base64url')
  ensure(buffer.toString('base64url')===value,'Non-canonical base64url')
  return buffer
}

function expectedRP(origin:string) {
  const url = new URL(origin)
  ensure(url.origin===origin && (url.protocol==='https:' ||
    url.protocol==='http:' && url.hostname==='localhost'), 'Provide the trusted origin without a trailing slash')
  return url.hostname
}

export async function verifyApproval(proof:Proof, {origin,actor,actors,path,input}:{origin:string,actor:string,actors?:Actors,path?:string,input?:Dict}) {
  const rpID=expectedRP(origin)
  ensure(proof?.type==='web5.approve.v1' && proof.origin===origin && proof.rpID===rpID,'Passkey origin mismatch')
  ensure(bytes(proof.userId).length===32 && actor===proof.userId,'Actor mismatch')
  ensure(bytes(proof.nonce).length===32 && digest(proof.digest),'Invalid challenge parameters')
  const challenge=sha(JSON.stringify(['web5.approve.v1',actor,proof.digest,proof.nonce])).digest('base64url')
  ensure(proof.challenge===challenge,'Action digest or challenge mismatch')
  if (path!==undefined || input!==undefined) {
    ensure(typeof path==='string' && path.startsWith('/api/') && object(input) && !Object.hasOwn(input,'approvalId'),
      'Expected the original API path and request without approvalId')
    if(['/api/org/invite','/api/org/remove','/api/org/revoke','/api/org/command'].includes(path))
      ensure(digest(input.head),'Expected a signed previous journal head')
    ensure(hash(ordered(['web5.command.v1',path,input]))===proof.digest,'Request digest mismatch')
  }

  const publicKey=bytes(proof.publicKey)
  const deviceKey=bytes(proof.devicePublicKey),deviceSignature=bytes(proof.deviceSignature)
  ensure(bytes(proof.requestId).length===32 && deviceKey.length===1952 && deviceSignature.length===3309,
    'Invalid ML-DSA-65 approval parameters')
  const bindingFingerprint=hash(ordered(['zweb.device-binding/1',proof.publicKey,proof.devicePublicKey]))
  if (actors!==undefined) {
    ensure(object(actors) && Object.hasOwn(actors,actor) && Array.isArray(actors[actor]) &&
      actors[actor].includes(bindingFingerprint), 'Credential pair missing from trusted actor bindings')
  }
  const assertion=proof.assertion
  ensure(assertion?.id===proof.credentialId && assertion.rawId===assertion.id,'Credential mismatch')
  ensure(Object.keys(assertion).every(field=>['id','rawId','type','response','clientExtensionResults','authenticatorAttachment'].includes(field)) &&
    (assertion.clientExtensionResults==null || ordered(assertion.clientExtensionResults)==='{}') &&
    (assertion.authenticatorAttachment==null || ['platform','cross-platform'].includes(assertion.authenticatorAttachment)) &&
    Object.keys(assertion.response).every(field=>['authenticatorData','clientDataJSON','signature','userHandle'].includes(field)),
    'Unexpected assertion data')
  const message=Buffer.from(ordered(['zweb.device/1',origin,'approve',proof.requestId,challenge,assertion,proof.devicePublicKey]))
  ensure(message.length<=1048576,'Oversized device message')
  ensure(verify(deviceKey,message,deviceSignature),'ML-DSA-65 approval signature verification failed')
  const response=assertion.response
  // Linked devices use distinct resident credentials even when a passkey
  // provider syncs them. Reconstruct the handle from the verified signer.
  const linked=sha(ordered(['zweb.link.handle/1',actor,proof.devicePublicKey])).digest('base64url')
  ensure(!response.userHandle || response.userHandle===actor || response.userHandle===linked,'Invalid user handle')
  const client=parseExport(new TextDecoder('utf-8',{fatal:true}).decode(bytes(response.clientDataJSON)))
  ensure(object(client) && !client.crossOrigin && !client.topOrigin,'Unexpected cross-origin assertion')
  const result=await verifyAuthenticationResponse({
    expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:rpID,
    requireUserVerification:true,response:assertion,
    credential:{id:assertion.id,publicKey,counter:0}
  })
  ensure(result.verified,'Passkey signature verification failed')
  return {actor,fingerprint:hash(publicKey),deviceFingerprint:hash(deviceKey),bindingFingerprint,
    digest:proof.digest,challenge,actorBinding:actors?'pinned':'embedded keys only',
    request:path===undefined?'digest only':'matches supplied request'}
}

function verifyMachine(body:EventBody,origin:string,grants:Map<string,Grant>,members:Members){
  const {actor,proof,id,realm,previous:head,command:cmd}=body
  const path='/api/machine/command'
  const grant=grants.get(actor)
  ensure(grant && grant.publicKey===proof.publicKey,'Unbound machine credential')
  const collection=cmd.type.startsWith('work.')?'missionIds':cmd.type==='resource.observe'?'accountIds':'caseIds'
  const target=cmd[collection.slice(0,-1)]
  ensure(typeof target==='string','Invalid machine target')
  for(let g:Grant|undefined|null=grant;g;g=g.parent?grants.get(g.parent):null){
    ensure(!g.revoked && members.get(g.issuer)?.includes('owner') && members.has(g.controller) &&
      Date.parse(g.expiresAt)>Date.parse(body.time),'Inactive machine grant or ancestor')
    ensure(g.scope.actions.includes(cmd.type) && g.scope[collection]?.includes(target) &&
      /^(work\.(claim|renew|submit|review|dispute|note)|dispatch\.(claim|release|receipt)|resource\.observe|case\.act)$/.test(cmd.type),'Action outside machine grant')
  }
  ensure(proof.origin===origin && proof.userId===actor && proof.type==='zweb.machine/1','Unexpected machine actor')
  const ttl=Date.parse(proof.expiresAt)-Date.parse(body.time)
  ensure(ttl>0 && ttl<=120000 && new Date(proof.expiresAt).toISOString()===proof.expiresAt,'Expired machine signature')
  const message=Buffer.from(ordered(['zweb.machine/1',origin,path,{realm,id,head,cmd},proof.expiresAt]))
  ensure(proof.digest===hash(message),'Machine request digest mismatch')
  ensure(verify(bytes(proof.publicKey),message,bytes(proof.signature)),'Invalid ML-DSA-65 machine signature')
  return {seq:body.seq,path,actor,digest:proof.digest,grantEvent:grant.seq,actorBinding:'delegated machine key'}
}

async function verifyFormation(body:EventBody,members:Members,record:RecordAssertion,origin:string){
  const {realm:id,actor,command:{name,formation}}=body
  const {packet,consents,digest}=formation
  ensure(!body.command.selfManaged && body.id==='genesis' && body.command.type==='org.create','Invalid joint genesis')
  ensure(packet.origin===origin && packet.id===id && packet.name===name && digest===hash(ordered(packet)), 'Founding packet mismatch')
  ensure(Array.isArray(packet.participants) && packet.participants.length>=3,'Missing joint founders')
  const founders=new Map<string,Packet["participants"][number]>(),keys=new Set<string>(),devices=new Set<string>()
  ensure(Date.parse(packet.expiresAt)>Date.parse(body.time),'Expired founding packet')
  for(const p of packet.participants){
    ensure(!founders.has(p.id),'Duplicate founder')
    founders.set(p.id,p)
  }
  ensure(founders.has(actor),'Only a participant can activate')
  ensure(Array.isArray(consents) && consents.length===founders.size,'Incomplete founder consent')
  for(const consent of consents){
    const p=founders.get(consent.actor)
    ensure(p && !members.has(p.id),'Missing or duplicate consent')
    ensure(Date.parse(consent.at)<=Date.parse(body.time) && !keys.has(consent.proof?.publicKey) &&
      !devices.has(consent.proof?.devicePublicKey),'Invalid or repeated founding signer')
    keys.add(consent.proof.publicKey)
    devices.add(consent.proof.devicePublicKey)
    await record(body.seq,p.id,consent.proof,{path:'/api/founding/consent',input:{id,digest}})
    members.set(p.id,p.seat==='board'?['owner']:['member'])
  }
  return {path:'/api/founding/activate',input:{id,digest}}
}

function requestFor(body:EventBody,members:Members,invites:Map<string,Command & {issuer:string}>):Request {
  const {actor,realm,previous:head,id,command:cmd}=body
  const request=(op:string,input:Dict)=>({path:'/api/org/'+op,input})
  if(body.seq===1){
    ensure(cmd.type==='org.create' && id==='genesis' && (cmd.selfManaged===undefined||cmd.selfManaged===true),'Expected a founding event')
    members.set(actor,['owner'])
    return request('create',{name:cmd.name,...(cmd.selfManaged===true?{selfManaged:true}:{})})
  }
  if(cmd.type==='member.join'){
    const entry=invites.get(cmd.tokenHash)
    ensure(!members.has(actor) && entry && members.get(entry.issuer)?.includes('owner') && ordered(entry.roles)===ordered(cmd.roles) &&
      Date.parse(entry.expiresAt)>Date.parse(body.time),'Missing or mismatched invitation')
    invites.delete(cmd.tokenHash)
    members.set(actor,cmd.roles)
    return request('join',{tokenHash:cmd.tokenHash})
  }
  ensure(members.has(actor),'Actor was not a member')
  if(cmd.type.startsWith('member.')){
    ensure(members.get(actor)?.includes('owner'),'Membership action by a non-owner')
    if(cmd.type==='member.invite'){
      ensure(digest(cmd.tokenHash) && !invites.has(cmd.tokenHash) && Array.isArray(cmd.roles) &&
        !cmd.roles.includes('owner'),'Invalid invitation')
      invites.set(cmd.tokenHash,{...cmd,issuer:actor})
      return request('invite',{realm,head,roles:cmd.roles})
    }
    if(cmd.type==='member.revoke'){
      ensure(invites.delete(cmd.tokenHash),'No pending invitation')
      return request('revoke',{realm,head,digest:cmd.tokenHash})
    }
    if(cmd.type==='member.remove'){
      ensure(actor!==cmd.userId && !members.get(cmd.userId)?.includes('owner') && members.delete(cmd.userId),'Unexpected removal')
      for(const [token,invite] of invites)if(invite.issuer===cmd.userId)invites.delete(token)
      return request('remove',{realm,head,userId:cmd.userId})
    }
  }
  ensure(typeof cmd.type==='string' && /^(?!org\.|member\.)[a-z]+\.[a-zA-Z0-9_-]+$/.test(cmd.type),'Unrecognized command')
  return request('command',{realm,head,id,cmd})
}

export async function verifyPasskeys(document:unknown,origin:string,trust:unknown={}) {
  const data=document as Book & {proof?:Proof,path?:string,input?:Dict},pins=trust as Pins
  expectedRP(origin)
  ensure(object(pins) && Object.keys(pins).every(k=>['actors','head','fingerprint','witness'].includes(k)),
    'Use an object with optional actors, head, witness and fingerprint pins')
  const {actors,head,fingerprint}=pins
  const limitations=[
    'The origin and actor key bindings must come from a trusted source outside the export.',
    'Approval covers the request digest. Timestamps, generated identifiers, names of participants and resulting state are service attestations.',
    'Membership checks do not establish full role policy, real-world identity, authenticator custody or external delivery.'
  ]
  if(actors===undefined)limitations.push('No actor pins supplied. Embedded passkey and ML-DSA-65 keys alone cannot prove enrollment.')
  if(data.proof && !data.events){
    ensure(pins.witness===undefined && !head && !fingerprint && data.path && data.input,'Detached request requires path and input, and permits only actor pins')
    const approval=await verifyApproval(data.proof,{actor:data.proof.userId,actors,origin,path:data.path,input:data.input})
    return {origin,approval,limitations}
  }
  const journal={...verifyExport(data,{fingerprint,head}),witness:null as null|{fingerprint:string,binding:string},signingKeys:[] as string[]}
  if(pins.witness!==undefined) ensure(digest(pins.witness) && data.witness,'Missing pinned witness')
  if(data.witness!==undefined){
    const key=witnessPin(data.witness.publicKey)
    verifyWitness(data,pins.witness??key,head)
    journal.witness={fingerprint:key,binding:pins.witness?'pinned':'embedded key only'}
  }else journal.witness=null
  journal.signingKeys=(data.keyHistory??[{kid:journal.fingerprint}]).map(k=>k.kid)
  ensure(data.state.live===true,'Expected an authenticated workspace')
  const seen=new Set<string>(),members:Members=new Map(),invites=new Map<string,Command & {issuer:string}>()
  const approvals:((Awaited<ReturnType<typeof verifyApproval>> & {seq:number,path:string,predecessorBinding?:string}) | ReturnType<typeof verifyMachine>)[]=[]
  const grants=new Map<string,Grant>()
  const joint=!!data.events[0].body.command.formation
  const plans=new Map<string,Command>()
  function board(body:EventBody){
    const cmd=body.command,id=cmd.id??body.id
    const owner=(user:string,value:boolean)=>{
      ensure(members.has(user),'Missing board member')
      members.set(user,value?['owner']:['member'])
    }
    if(cmd.type==='gov.resign')owner(body.actor,false)
    if(['gov.propose','gov.inquire','gov.recover','gov.endSeat'].includes(cmd.type))
      plans.set(cmd.type+id,cmd)
    if(cmd.type==='gov.closeSeat'){
      const seat=plans.get('gov.endSeat'+id)
      ensure(seat,'Missing seat termination decision')
      owner(seat.from,false)
    }
    if(cmd.type==='gov.restoreBoard'){
      const item=plans.get('gov.recover'+id)
      ensure(item,'Missing board restoration plan')
      for(const user of item.successors)owner(user,true)
    }
    if(['gov.activate','gov.cover','gov.restore'].includes(cmd.type)){
      const plan=plans.get((cmd.type==='gov.activate'?'gov.propose':'gov.inquire')+id)
      if(plan?.role==='board'){
        owner(plan.from,cmd.type==='gov.restore')
        owner(plan.to,cmd.type!=='gov.restore')
      }
    }
  }
  async function record(seq:number,actor:string,assertion:Proof,request:Request){
    const proof=await verifyApproval(assertion,{actor,actors,origin,...request})
    ensure(!seen.has(proof.challenge),'Repeated approval challenge')
    seen.add(proof.challenge)
    const result={seq,path:request.path,...proof,predecessorBinding:undefined as string|undefined}
    approvals.push(result)
    return result
  }
  for(const {body} of data.events){
    try{
      if(body.proof?.type==='zweb.machine/1'){
        approvals.push(verifyMachine(body,origin,grants,members))
        continue
      }
      const request:Request=body.seq===1 && body.command.formation
        ? await verifyFormation(body,members,record,origin)
        : requestFor(body,members,invites)
      const management=['member.invite','member.remove','member.revoke'].includes(body.command.type)
      const proof=await record(body.seq,body.actor,body.proof,request)
      const cmd=body.command
      if(joint)board(body)
      if(cmd.type==='delegate.grant'){
        const principal='machine:'+hash(ordered(cmd.publicKey)).slice(7)
        ensure(validKey({kty:'AKP',alg:'ML-DSA-65',pub:cmd.publicKey}) &&
          members.get(body.actor)?.includes('owner') && !grants.has(principal) &&
          (!cmd.parent || grants.has(cmd.parent)),'Invalid machine grant')
        grants.set(principal,{...cmd,issuer:body.actor,seq:body.seq})
      }else if(cmd.type==='delegate.revoke'){
        const g=grants.get(cmd.grantId)
        ensure(g && (members.get(body.actor)?.includes('owner') || g.controller===body.actor),'Invalid machine revocation')
        g.revoked=true
      }
      if(cmd.type==='member.remove' || cmd.type.startsWith('gov.')){
        for(const g of grants.values())
          if(!members.get(g.issuer)?.includes('owner') || !members.has(g.controller))g.revoked=true
      }
      if(management)proof.predecessorBinding='signed'
    }catch(e){throw Error('Event '+body.seq+' · '+String(e instanceof Error ? e.message : e))}
  }
  return {origin,journal,approvals,limitations}
}

function read(path:string){
  const stat=statSync(path)
  ensure(stat.isFile() && stat.size<=64*1024*1024,'Expected a file up to 64 MiB')
  return parseExport(new TextDecoder('utf-8',{fatal:true}).decode(readFileSync(path)))
}
if(import.meta.main){
  const [path,origin,pins,...extra]=process.argv.slice(2)
  if(!origin || extra.length){
    console.error('Usage: bun apps/verifier/passkey.ts export.json https://trusted-origin.example [pins.json]')
    process.exitCode=path==='--help'?0:3
  }else try{
    console.log(JSON.stringify(await verifyPasskeys(read(path),origin,pins?read(pins):{}),null,2))
  }catch(e){
    console.error('Verification failed:',String(e instanceof Error ? e.message : e))
    process.exitCode=1
  }
}
