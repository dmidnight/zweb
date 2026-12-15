// Receiver-side policy. No supplied result can override the local floor, verifier
// keys, execution target, or the deterministic regeneration of the signed input.
import {p256} from '@noble/curves/p256'
import {sha256} from '@noble/hashes/sha256'
import {explore} from './assurance-model.ts'
import {checkProof,enforceFragment,trustTransition} from './fragment.ts'
import {runtime} from './runtime.ts'

import type {Hash,Actor,Command} from '../types.ts'
import type {FragmentRequest,Scope,Trust} from './fragment.ts'
export type {Actor}
export type Policy=Trust & {version:number,floor:string,scope?:Scope}
export type Trace={action:string,actor:string,denied:string[],scenarios:string[],effect:string|null}
export type CheckRequest=FragmentRequest & {
  hashes:{decision:string,trust:string},subject:{target:string,policy:string,assumptions:string},
  trace:Trace[],authors:string[],actors:Actor[]
}
type Candidate={
  definition:FragmentRequest['definition'],level:string,authors:string[],head:string,
  firstParty?:boolean,checks?:unknown
}
type Obligation={id:string,method:string,statement:string,evidence:string}
type Input={
  ir:FragmentRequest['ir'],
  manifest:{level?:string,subject:{policy:string,source:string,ir:string,target:string},obligations:Obligation[]},
  bundle:{trace:Trace[],changes:unknown[]}
}
type SignedEvidence={publicKey:JsonWebKey,signature:string,body:{
  request:string,result:string,premises:string,model?:unknown,
  proof:{statement:string,refinement:string},
  solver:{tool:string,logic:string,answers:string[],input:string,translation:{kernel:string,proof:unknown}},
  witnesses:string[],exploration?:{bound:number,covered:string[],counterexamples:unknown[],unexplored:unknown[],fairness:string}
}}
export type AssuranceContext={hash:Hash,runtime?:string,assurance?:Policy,actor?:Pick<Actor,'kind'|'roles'>,now?:string}
type ReviewContext=AssuranceContext & {actors:Actor[],previewAssurance?:boolean}
type Receipt={request?:CheckRequest,checks?:SignedEvidence[]}
export type AssuranceState={
  assurance?:Policy,cases:{items:{id:string,definition:unknown}[]},
  designer:{drafts:{id:string,stage:string,level:string,process?:string,definition:unknown,report?:Receipt}[],
    releases:{draftId:string,process:string}[],definitions:{object:string}[]}
}
const levels=['standard','enhanced','high','formal']
function require(ok:unknown,reason:string):asserts ok{if(!ok)throw Error(reason)}
function ordered(x:unknown):unknown{
  if(Array.isArray(x))return x.map(ordered)
  if(!x||typeof x!=='object')return x
  return Object.fromEntries(Object.entries(x).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>[k,ordered(v)]))
}
const bytes=(x:unknown)=>new TextEncoder().encode(JSON.stringify(ordered(x)))
const decode=(s:string)=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
function signature(report:SignedEvidence){
  try{
    const {publicKey:k,body,signature:s}=report
    return k.kty==='EC'&&k.crv==='P-256'&&!Object.hasOwn(k,'d')&&
      typeof k.x==='string'&&typeof k.y==='string'&&[k.x,k.y].every(field=>/^[\w-]{43}$/.test(field))&&/^[\w-]{86}$/.test(s)&&
      p256.verify(decode(s),sha256(bytes(body)),Uint8Array.of(4,...decode(k.x),...decode(k.y)))
  }catch{return false}
}

export function formalScope(code:string=runtime):Scope{
  return {profile:'web5.positive-guards/1',runtime:code,
    statements:['positive-dependencies','topology','permanent-checker-revocation']}
}
export function init<T extends object>(state:T):asserts state is T&{assurance:Policy}{
  Object.assign(state,{assurance:{floor:'standard',pins:[],revoked:[],version:1}})
}
export function apply(state:{assurance?:Policy},cmd:Command,ctx:AssuranceContext){
  if(!cmd.type.startsWith('assurance.'))return false
  require(ctx.actor?.kind==='person' && ctx.actor.roles.includes('owner'),'Only an owner can administer the verification policy.')
  const policy=state.assurance
  require(policy&&cmd.version===policy.version,'Review the latest verification policy.')
  if(cmd.type==='assurance.scope'){
    require(policy.pins.length,'Enroll the verifier first.')
    require(ctx.hash(cmd.scope)===ctx.hash(formalScope(ctx.runtime)),'Approval must name the exact receiver scope and runtime.')
    policy.scope=structuredClone(cmd.scope as Scope)
  }else if(cmd.type==='assurance.raise'){
    require(typeof cmd.floor==='string'&&levels.indexOf(cmd.floor)>levels.indexOf(policy.floor) && cmd.floor!=='formal','Unsupported or reduced assurance floor.')
    require(policy.pins.length,'Enroll the verifier first.')
    policy.floor=cmd.floor
  }else{
    const id=cmd.fingerprint
    require(typeof id==='string'&&/^sha256:[\da-f]{64}$/.test(id),'Use a SHA-256 fingerprint.')
    if(cmd.type==='assurance.pin'){
      require(!policy.revoked.includes(id)&&!policy.pins.includes(id),'Verifier already recorded.')
      trustTransition(policy,'pin',id)
    }else{
      require(cmd.type==='assurance.revoke'&&policy.pins.includes(id),'Unknown verifier.')
      trustTransition(policy,'revoke',id)
    }
  }
  policy.version++
  return true
}

function checkEvidence(check:SignedEvidence,request:CheckRequest,policy:Policy,hash:Hash){
  require(check && policy.pins.includes(hash(check.publicKey)) && signature(check),'Unsigned or untrusted verification evidence.')
  const b=check.body
  require(b.request===hash(request),'Evidence belongs to a different request.')
  require(b.result==='pass' && b.premises==='sat','Unsatisfied premises or inconclusive verification.')
  const s=b.solver
  require(s?.tool==='Z3' && s.logic==='QF_LIA' && hash(s.answers)===hash(['sat','sat']) &&
    /^sha256:[0-9a-f]{64}$/.test(s.input),'Invalid solver result.')
  const required=request.definition.actions.map(a=>a.id)
  const translation=request.ir.steps.map(op=>{
    const atoms=[['actor',op.kind],['role',op.role],...op.requires.map(id=>['current',id]),
      ...op.independentOf.map(id=>['separate',id]),...op.evidence.map(id=>['evidence',id])]
    return [op.id,hash(atoms.sort()),op.effect??null]
  })
  require(s.translation?.kernel==='compact-guard-normalization/1' &&
    hash(s.translation.proof)===hash(translation),'Invalid translation certificate.')
  require(Array.isArray(b.witnesses)&&b.witnesses.length===required.length&&
    required.every(id=>b.witnesses.includes(id)),'Missing positive capability witnesses.')
  if(['high','formal'].includes(request.level)){
    const e=b.exploration
    require(e && Number.isSafeInteger(e.bound) && e.bound>=4 && Array.isArray(e.covered) &&
      ['concurrent','correction','failure','recovery'].every(id=>e.covered.includes(id)) &&
      Array.isArray(e.counterexamples)&&!e.counterexamples.length&&Array.isArray(e.unexplored)&&!e.unexplored.length&&
      typeof e.fairness==='string'&&e.fairness.trim(),'Incomplete interleavings, counterexamples or missing bounds.')
    require(e.bound<=12 && hash(b.model)===hash(explore(request.ir.steps,e.bound)),'Exploration differs from the local model.')
  }
  if(request.level==='formal'){
    require(policy.scope && hash(policy.scope)===hash(formalScope(request.hashes.runtime)),
      'Formal activation requires a receiver kernel with an approved scope.')
    require(checkProof(request,b.proof,request.hashes.runtime)===true,'Invalid formal certificate.')
  }
}
export type Report<R extends Input=Input>=Input&Omit<R,'manifest'>&{
  manifest:Omit<R['manifest'],'level'|'obligations'>&{level:string,obligations:Obligation[]}
  request?:CheckRequest,checks?:SignedEvidence[],policy?:Policy
}
export function assure<R extends Input>(report:R,d:Candidate,ctx:ReviewContext&{previewAssurance:true,assurance:Policy}):{request:CheckRequest}
export function assure<R extends Input>(report:R,d:Candidate,ctx:ReviewContext):Report<R>
export function assure(report:Input,d:Candidate,ctx:ReviewContext):(Input&Receipt&{policy?:Policy})|{request:CheckRequest}{
  if(!ctx.assurance)return report
  const {hash,assurance:policy}=ctx
  const {manifest,bundle,ir}=report
  const level=d.level
  const required=levels.indexOf(policy.floor)
  require(required>=0 && levels.indexOf(level)>=required,'Candidate is below the receiver floor.')
  const code=ctx.runtime??runtime
  const actors=ctx.actors.map(({id,kind,controller,roles})=>({id,kind,controller,roles}))
  const hashes={runtime:code,decision:hash({head:d.head,objective:d.definition.objective,
    changes:bundle.changes,trace:bundle.trace,level}),trust:hash(policy)}
  const subject={...manifest.subject,compiler:code,semantics:code,policy:hash([manifest.subject.policy,hashes]),
    assumptions:hash([actors,'isolated vectors without live effects'])}
  const request:CheckRequest={profile:'web5.check/1',subject,level,definition:d.definition,ir,hashes,trace:bundle.trace,authors:d.authors,actors}
  if(level==='formal' && policy.scope){
    require(hash(policy.scope)===hash(formalScope(code)),'Reapprove the scope for the installed runtime.')
    require(d.definition.object!=='process-change' && !d.firstParty && d.definition.actions.length<=48 &&
      d.definition.actions.every(a=>a.kind==='person'&&!a.effect),'Outside the approved formal fragment.')
    request.scope=structuredClone(policy.scope)
  }
  if(ctx.previewAssurance)return {request}
  const checks=(d.checks??[]) as SignedEvidence[]
  require(Array.isArray(checks)&&checks.length===(level==='standard'?0:1),'Attach exactly one signed receiver check for a stronger level.')
  const bound={...bundle,subject:hash(subject)}
  const obligations=manifest.obligations.map(o=>({...o,evidence:hash(bound)}))
  for(const check of checks){
    checkEvidence(check,request,policy,hash)
    for(const method of ['simulation','solver',...(level==='high'?['model-check']:level==='formal'?['model-check','theorem','refinement']:[])]){
      obligations.push({id:'receiver-'+method,method,statement:method==='theorem'?check.body.proof.statement:
        method==='refinement'?check.body.proof.refinement:hash([method,request]),evidence:hash(check)})
    }
  }
  return {manifest:{...manifest,subject,level,obligations},ir,bundle:bound,request,checks,policy:structuredClone(policy)}
}

export function guard(state:AssuranceState,cmd:Command,ctx:AssuranceContext){
  ctx.assurance=state.assurance
  const policy=state.assurance
  if(!policy)return
  if(cmd.type==='design.simulate'||cmd.type==='design.activate'){
    const candidate=state.designer.drafts.find(d=>d.id===cmd.draftId)
    const previous=state.designer.releases.filter(d=>d.process===candidate?.process).at(-1)
    const protectedLevel=state.designer.drafts.find(d=>d.id===previous?.draftId)?.level??'standard'
    require(candidate&&levels.indexOf(candidate.level)>=levels.indexOf(protectedLevel),'Cannot downgrade a protected release.')
  }
  // Receipt recording and cancellation must remain available during suspension.
  if(cmd.type==='dispatch.receipt'||cmd.type==='case.effect'&&cmd.outcome==='cancel')return
  const item=cmd.type==='case.open'?null:state.cases.items.find(c=>c.id===cmd.caseId)
  const definition=item?.definition??state.designer.definitions.find(d=>d.object===cmd.process)
  if(!definition||(!cmd.type.startsWith('case.')&&!cmd.type.startsWith('dispatch.')))return
  const draft=state.designer.releases.slice().reverse().map(r=>state.designer.drafts.find(d=>d.id===r.draftId))
    .find(d=>d?.stage==='active'&&ctx.hash(d.definition)===ctx.hash(definition))
  const receipt=draft?.report
  require(receipt?.request && receipt.request.hashes.runtime===(ctx.runtime??runtime) &&
    levels.indexOf(receipt.request.level)>=levels.indexOf(policy.floor) &&
    receipt.checks&&receipt.checks.every(c=>policy.pins.includes(ctx.hash(c.publicKey))),
    'Execution suspended. Reauthorize this definition under the current runtime and verification policy.')
  if(receipt.request.level==='formal'){
    require(ctx.hash(policy.scope)===ctx.hash(receipt.request.scope),'Formal execution scope changed.')
    const check=receipt.checks[0]
    enforceFragment(receipt.request,check.body.proof,{item,cmd,policy,pin:ctx.hash(check.publicKey),now:ctx.now!})
  }
}
