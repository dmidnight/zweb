// Trusted boundary: callers authenticate the session, verify and consume one
// request-bound passkey assertion, and resolve opaque invitation tokens inside
// the same storage transaction as this transition. No principal comes from cmd.
import {hash,verify} from './index.ts'
import {view as project} from './index.ts'
import * as governance from '../governance/index.ts'
import * as designer from '../designer/index.ts'
import * as cases from '../cases/index.ts'
import * as work from '../work/index.ts'
import procedure from '../../examples/process-change.json' with {type:'json'}

import {runtime} from '../designer/runtime.ts'
import {jointGovernance} from './formation.ts'
import {initExtensions,applyExtension,extraActors,afterApply,validateDefinition,guard} from './extensions.ts'
import type {Actor} from '../governance/types.ts'
import type {Signer,User,Command,JournalEntry,Approval,Book,Ledger,Verification} from './index.ts'
import type {Formation} from './formation.ts'
import type {ExtensionState} from './extensions.ts'
type Invitation={issuer:string,roles:string[],tokenHash:string,expiresAt:string}
export type LiveState=ExtensionState & {
  mode:'live',live:true,now:string,invitations:Invitation[],
  governance:ReturnType<typeof governance.initial>,cases:cases.CaseState,
  designer:ReturnType<typeof designer.initial>&{selfManagedOwner?:string},
  work:ReturnType<typeof work.initial>
}
type Founding={realm?:string,user:User,name:string,proof:Approval,selfManaged?:boolean,formation?:Formation}
type Request={user:User,id:string,head:string,cmd:Command,proof:Approval}
type Input=Pick<JournalEntry['body'],'realm'|'time'|'actor'|'id'|'command'|'previous'|'participantName'|'proof'|'runtime'>
export {verify}
export const allowedRoles=Object.freeze(['member','designer','board','reviewer','publisher','steward',
  'applicant','officer','examiner','analyst','developer','auditor','appeals','reconciler','buyer','director','registrar','runner','custodian','oracle'])
const clean=<T>(x:T):T=>JSON.parse(JSON.stringify(x))
function requireThat(ok:unknown,message:string|undefined):asserts ok{if(!ok)throw Error(message)}
function validate(value:unknown,depth=0){
  requireThat(depth<=32,'Input nested too deeply.')
  if(value&&typeof value==='object')for(const [key,item] of Object.entries(value)){
    requireThat(!['__proto__','prototype','constructor'].includes(key),'Reserved key.')
    validate(item,depth+1)
  }
}
function participant(user:User,roles:string[]):Actor{
  requireThat(typeof user?.id==='string' && user.id.length>0 && typeof user.name==='string' && user.name.trim(),'Unknown member.')
  return {id:user.id,name:user.name,kind:'person',roles:[...roles],controller:user.id}
}
function start(realm:string,name:string,user:User,now:string,options:Command){
  requireThat(typeof name==='string' && name.trim().length>=3 && name.length<=90,'Name must have 3–90 characters.')
  const founder=participant(user,['owner',...allowedRoles.filter(role=>!['director','runner','custodian','oracle'].includes(role))])
  const g=governance.initial([founder],{name:name.trim(),formed:true,hash,nonce:realm,now})
  g.formation.consents=[{actor:user.id,at:now}]
  g.history=[{version:1,actor:user.id,at:now,charter:{...g.charter},digest:g.formation.digest}]
  const state:Omit<LiveState,keyof ExtensionState>={mode:'live',live:true,now,invitations:[],governance:g,cases:cases.initial(),designer:designer.initial([procedure]),work:{missions:[]}}
  if(options.version===2){
    if(options.formation)state.governance=jointGovernance(options.formation as Formation,realm,name,user,now)
    state.governance.requireHealth=true
    initExtensions(state,user,{...options,realm,now})
  }
  return state as LiveState
}
function memberChange(state:LiveState,cmd:Command,user:User,actor?:Actor){
  const g=state.governance
  const protectedRoles=['board','executive','publisher','director','steward','registrar','owner']
  if(g.joint||g.collective){
    if(cmd.roles)requireThat(Array.isArray(cmd.roles)&&!cmd.roles.some(role=>protectedRoles.includes(role)),'Constitutional appointments require governance.')
    if(cmd.type==='member.remove'){
      requireThat(typeof cmd.userId==='string','Cannot remove this member.')
      const target=g.actors.find(a=>a.id===cmd.userId)
      requireThat(!target?.roles.some(role=>protectedRoles.includes(role)) &&
        !g.boardSeats?.some(s=>s.actor===cmd.userId)&&!g.collective?.board.some(s=>s.actor===cmd.userId) &&
        !g.continuity?.reviewers.includes(cmd.userId)&&!g.continuity?.voters.includes(cmd.userId),'Handle protected appointments through governance.')
    }
  }
  if(cmd.type!=='member.join')requireThat(actor?.roles.includes('owner'),'Owner required.')
  if(cmd.type!=='member.remove')requireThat(typeof cmd.tokenHash==='string' && /^sha256:[a-f0-9]{64}$/.test(cmd.tokenHash),'Missing invitation digest.')
  if(['member.invite','member.join'].includes(cmd.type)){
    requireThat(Array.isArray(cmd.roles)&&cmd.roles.length&&cmd.roles.every(role=>allowedRoles.includes(role)) &&
      new Set(cmd.roles).size===cmd.roles.length,'Invalid roles.')
    requireThat(!(cmd.roles.includes('director')&&cmd.roles.includes('publisher')),'Keep director and publisher separate.')
  }
  if(cmd.type==='member.invite'){
    requireThat(typeof cmd.expiresAt==='string'&&Array.isArray(cmd.roles)&&typeof cmd.tokenHash==='string'&&Date.parse(cmd.expiresAt)>Date.parse(state.now) && !state.invitations.some(i=>i.tokenHash===cmd.tokenHash),'Invalid invitation.')
    state.invitations.push({issuer:user.id,roles:[...cmd.roles],tokenHash:cmd.tokenHash,expiresAt:cmd.expiresAt})
    return
  }
  if(cmd.type==='member.join'||cmd.type==='member.revoke'){
    const grant=state.invitations.find(i=>i.tokenHash===cmd.tokenHash)
    requireThat(grant && Date.parse(grant.expiresAt)>Date.parse(state.now) &&
      g.actors.some(a=>a.id===grant.issuer && a.roles.includes('owner')),'Invitation unavailable.')
    state.invitations=state.invitations.filter(i=>i!==grant)
    if(cmd.type==='member.revoke')return
    requireThat(hash(grant.roles)===hash(cmd.roles),'Invitation roles changed.')
  }
  switch(cmd.type){
    case 'member.join':
      requireThat(!actor,'Already a member.')
      requireThat(Array.isArray(cmd.roles),'Invalid roles.')
      g.actors.push(participant(user,cmd.roles))
      break
    case 'member.remove': {
      const member=g.actors.find(a=>a.id===cmd.userId)
      requireThat(member && !member.roles.includes('owner'),'Cannot remove this member.')
      requireThat(!g.inquiries.some(i=>i.status==='covered' && [i.from,i.to].includes(member.id)),'Resolve temporary coverage first.')
      g.actors=g.actors.filter(a=>a.id!==member.id)
      for(const m of state.work.missions)for(const task of m.tasks){
        if(task.lease?.actor===member.id && task.status==='running'){
          task.status='uncertain'
          task.fence++
        }
      }
      break
    }
    default: throw Error('Unknown membership command.')
  }
  g.roster++
  for(const item of [...g.proposals,...g.inquiries])if(['open','challenged'].includes(item.status))item.status='stale'
}
function apply(original:LiveState,{id,actor:actorId,command:cmd,time:now,participantName,proof,realm,previous:head,runtime}:Input,publicKey:JsonWebKey){
  requireThat(original.live && Date.parse(now)>=Date.parse(original.now),'Invalid workspace or clock regression.')
  const state=structuredClone(original)
  state.now=now
  const g=state.governance
  const actors=[...governance.actorsAt(g,now),...extraActors(state,now)]
  const actor=actors.find(a=>a.id===actorId)
  const prefix=cmd.type.split('.')[0]
  const ctx={id,actor,actors,hash,now,definitions:state.designer.definitions,cases:state.cases,
    proof,realm,head,state,publicKey,runtime,policy:hash({version:g.version,roster:g.roster,epochs:g.epochs,people:actors,charter:g.charter})}
  guard(state,cmd,ctx)
  if(prefix==='member'){
    memberChange(state,cmd,{id:actorId,name:participantName!},actor)
    afterApply(state,cmd,ctx)
    return clean(state)
  }
  requireThat(actor,'Membership required.')
  if(prefix==='gov')requireThat(cmd.role!=='member'&&(cmd.role!=='owner'||g.collective),'Membership cannot be transferred as an office.')
  if(cmd.type==='case.open')requireThat(cmd.process!=='process-change','Use the governed process editor.')
  if(prefix==='design'||cmd.type==='migration.import'){
    // Internal execution principals label compiler and registry operations.
    // Neither is a member, can sign in, or can supply a human approval.
    ctx.actors=[...actors,
      {id:'internal:revision',kind:'agent',controller:'internal:revision',roles:['designer']},
      {id:'internal:compiler',kind:'system',controller:'internal:compiler',roles:['compiler','runner','registry']}]
  }
  if(!applyExtension(state,cmd,ctx)){
    const input=structuredClone(cmd)
    const authenticated={...ctx,actor}
    switch(prefix){
      case 'gov': governance.apply(g,input,authenticated);break
      case 'case': cases.apply(state.cases,input,authenticated);break
      case 'design': designer.apply(state.designer,input,authenticated);break
      case 'work': work.apply(state.work,input,authenticated);break
      default: throw Error('Unsupported workspace command.')
    }
  }
  if(prefix==='design'){
    const d=state.designer.drafts.find(item=>item.id===cmd.draftId)
    if(d&&d.process!=='process-change')validateDefinition(state,d.definition)
  }
  if(cmd.type==='case.open'&&state.designer.releases.filter(r=>r.process===cmd.process).at(-1)?.firstParty){
    const item=state.cases.items.find(c=>c.id===cmd.caseId)
    if(item)item.assurance='first-party'
  }
  // Invitations issued under an ended appointment must never revive on
  // reappointment of the same principal, even if the invitation has time left.
  if(prefix==='gov'){
    state.invitations=state.invitations.filter(({issuer})=>
      g.actors.some(a=>a.id===issuer&&a.roles.includes('owner')) &&
      governance.epoch(g,issuer,'owner')===governance.epoch(original.governance,issuer,'owner'))
  }
  afterApply(state,cmd,ctx)
  return clean(state)
}
function proofBound(proof:Approval|undefined,id:string):asserts proof is Approval{
  requireThat(proof?.type===(id.startsWith('machine:')?'web5.machine.v1':'web5.approve.v1') && proof.userId===id && typeof proof.digest==='string' && proof.digest.length,'Missing actor approval.')
}
function append(book:Ledger,key:Signer,state:LiveState,{user,id,cmd,proof}:Omit<Request,'head'>):Book<LiveState>{
  proofBound(proof,user.id)
  const firstParty=state.designer.drafts.some(d=>d.id===cmd.draftId&&d.firstParty)||
    state.cases.items.some(c=>c.id===cmd.caseId&&c.assurance==='first-party')
  const body=clean({runtime,assurance:firstParty?'first-party':undefined,realm:book.realm,id,time:state.now,actor:user.id,participantName:user.name,command:cmd,
    proof,signingKid:key.kid,seq:book.events.length+1,previous:book.head,stateDigest:hash(state)})
  const head=hash(body)
  const events=[...book.events,{body,digest:head,signature:key.sign(body)}]
  const seal=key.sign({profile:book.profile,realm:book.realm,head,count:events.length})
  const {witness,...rest}=book
  return {...rest,...(key.history?{keyHistory:key.history}:{}),state:clean(state),head,events,seal}
}
export function create(key:Signer,{realm=crypto.randomUUID(),name,user,proof,selfManaged,formation}:Founding){
  const cmd=clean({type:'org.create',name,version:2,selfManaged,formation})
  const state=start(realm,name,user,new Date().toISOString(),{...cmd,runtime})
  return append({profile:'web5-local/1',realm,publicKey:key.publicKey,events:[],head:null},key,state,
    {user,id:'genesis',cmd,proof})
}
export function execute(book:Book<LiveState>,key:Signer,{user,id,head,cmd,proof}:Request){
  requireThat(typeof id==='string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id) && typeof cmd?.type==='string','Invalid command identifier.')
  validate(cmd)
  proofBound(proof,user.id)
  const report=verify(book,hash(key.publicKey))
  requireThat(report.valid,report.error)
  const previous=book.events.find(e=>e.body.id===id)
  if(previous){
    requireThat(previous.body.actor===user.id && hash(previous.body.command)===hash(cmd),'Request ID conflict')
    return book
  }
  if(head!==book.head)throw Object.assign(Error('Workspace changed. Refresh and review.'),{status:409,code:'stale'})
  const state=apply(book.state,{id,actor:user.id,command:cmd,time:new Date().toISOString(),participantName:user.name,runtime,proof,realm:book.realm,previous:book.head},book.publicKey)
  return append(book,key,state,{user,id,cmd,proof})
}
export function view(book:Book<LiveState>,actorId:string){
  requireThat(book.state.live && book.state.governance.actors.some(a=>a.id===actorId),'Membership required.')
  const result=project({...book,state:{...book.state,now:new Date().toISOString()}},actorId)
  result.actors.push(...extraActors(result,result.now))
  return result
}
// Replays the state machine from the signed service transcript. Authentication
// and invite-token resolution are service attestations, not independently
// re-established here from a passkey registry or the raw bearer token.
export function replay(input:unknown,pin:string,head?:string):Verification{
  const book=input as Book<LiveState>
  const report=verify(book,pin,head)
  if(!report.valid)return report
  let state:LiveState,seq
  try{
    for(const {body} of book.events){
      seq=body.seq
      proofBound(body.proof,body.actor)
      validate(body.command)
      if(seq===1){
        requireThat(body.id==='genesis'&&body.command.type==='org.create','Invalid genesis.')
        state=start(book.realm,body.command.name as string,{id:body.actor,name:body.participantName!},body.time,{...body.command,runtime:body.runtime})
      }else state=apply(state!,body,book.publicKey)
      requireThat(hash(state)===body.stateDigest,'State mismatch.')
    }
    return {...report,replayed:true}
  }catch(e){return {valid:false,error:'Replay stopped at event '+seq+' · '+(e instanceof Error?e.message:String(e))}}
}
