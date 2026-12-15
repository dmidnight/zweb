// Local, synthetic, complete snapshot adapter. Neither an imported claim nor a
// cutover receipt supplies evidence to satisfy an action in the new process.
import {apply as applyCase,type Actor,type CaseState,type Definition} from '../cases/index.ts'
import type {Hash,Command} from '../types.ts'
export type {Actor}

type Obligation={id:string,provider:string,cents:number}
type Stamp={id:string,by:string,controller:string,at:string}
type Delivery={key:string,version:number,digest:string,status:string}
type Row={
  key:string,version:number,title:string,observed:string,history:string,appeal:boolean,
  hold:boolean,deadline:string,obligation:Obligation|null
}
export type Snapshot={
  source:string,process:string,cutoff:string,rows:Row[],controls:{objects:number,pendingCents:number}
}
type Link=Stamp & {key:string,caseId:string}
export type Batch=ReturnType<typeof inspect>&{
  id:string,staged:Stamp,status:'staged'|'fenced'|'active'|'discarded',revision:number,
  links:Link[],receipts:(Stamp&{key:string,provider:string,outcome:string,reference:string})[],
  discarded?:Stamp,stopped?:(Stamp&{reference:string,cutoff:string})|null,
  admitted?:(Stamp&{writerGeneration:string})|null,sourcePin?:string,
  migrated?:{realm:string,generation:string,links:Link[],head:string}
}
export type Manifest={source:string,digest:string}[]
export type Adoption={batches:Batch[],realm?:string,exit?:(Stamp&{
  status:'paused'|'sealed',destination:string,manifest:Manifest,
  witness?:string,sealedAt?:string,sealId?:string
})|null}
export type Context={actor:Actor|undefined,actors:Actor[],now:string,id:string,hash:Hash,definitions:Definition[],cases?:CaseState}
export type AdoptionCommand=Command
export function initial(_actors?:unknown):Adoption { return {batches:[]} }
function check(ok:unknown,message:string):asserts ok { if(!ok) throw new Error(message) }
const fields=(obj:unknown,list:string[])=>{
  check(obj && typeof obj==='object' && !Array.isArray(obj) && Object.keys(obj).every(k=>list.includes(k)),
    'Unrecognized fields. Do not include credentials, grants, or access tokens.')
}
function text(value:unknown,max=140) {
  check(typeof value==='string' && value.trim() && value.length<=max,'Missing or oversized text field.')
  return value.trim()
}
function token(value:unknown) {
  check(typeof value==='string' && /^[a-zA-Z0-9_-]{1,64}$/.test(value),'Use a stable identifier of up to 64 letters, digits, dashes or underscores.')
  return value
}
const amount=(v:unknown)=>typeof v==="number"&&Number.isSafeInteger(v) && v>=0 && v<=10000000000
function date(s:unknown) {
  check(typeof s==='string' && Number.isFinite(Date.parse(s)) && new Date(s).toISOString()===s,'Use UTC timestamps with milliseconds.')
  return s
}
function actorCan(a:Actor|undefined,role:string,now:string):a is Actor {
  return !!a && a.kind==='person' && a.roles.includes(role) && !!a.controller && !a.revoked && !a.suspended &&
    a.active!==false && (!a.validFrom || Date.parse(a.validFrom)<=Date.parse(now)) && (!a.validUntil || Date.parse(a.validUntil)>Date.parse(now))
}
export const roleFor={stage:'owner',stop:'reconciler',admit:'publisher',discard:'owner',open:'owner',settle:'reconciler'}

export function sample(now:string,source='district-07'):Snapshot {
  const stamp=(hours:number)=>new Date(Date.parse(now)+hours*3600000).toISOString()
  const row={key:'P-42',version:1,observed:stamp(-4),title:'Terrace permit · revision 2',deadline:stamp(72),
    history:'Appeal filed. One review signature unavailable.',hold:true,appeal:true,
    obligation:{id:'RF-702',provider:'billing-781',cents:8400}}
  return {source,process:'permit',cutoff:stamp(-1),controls:{objects:2,pendingCents:8400},rows:[
    row,{...row},{key:'P-43',version:1,observed:stamp(-2),title:'Canopy permit',deadline:stamp(120),
      history:'Drawing submitted. Supporting authority unknown.',hold:false,appeal:false,obligation:null}]}
}

// Covers a complete source namespace for one process, with ordered versions
// beginning at one for each key. Duplicate deliveries are never new work.
export function inspect(raw:unknown,ctx:Pick<Context,"definitions"|"now"|"hash">) {
  const input=raw as Snapshot
  fields(input,['source','process','cutoff','controls','rows'])
  const source=token(input.source),process=token(input.process),cutoff=date(input.cutoff)
  const def=ctx.definitions.find(d=>d.object===process)
  check(def && cutoff<=ctx.now,'Select a published process and an elapsed source cutoff.')
  fields(input.controls,['objects','pendingCents'])
  check(Number.isInteger(input.controls.objects) && input.controls.objects>0 && amount(input.controls.pendingCents),'Invalid source controls.')
  check(Array.isArray(input.rows) && input.rows.length && input.rows.length<=100,'Provide 1–100 source rows.')
  const unique=new Map<string,Row>(),issues:string[]=[],deliveries:Delivery[]=[],liabilities=new Map<string,Obligation & {key:string}>()
  for(const r of input.rows) {
    fields(r,['key','version','observed','title','history','appeal','hold','deadline','obligation'])
    token(r.key)
    check(Number.isSafeInteger(r.version) && r.version>0,'Invalid source version.')
    check(date(r.observed)<=cutoff && date(r.deadline),'Record is newer than the snapshot.')
    text(r.title);text(r.history,500)
    check(typeof r.appeal==='boolean' && typeof r.hold==='boolean','Provide hold and appeal flags.')
    if(r.obligation!==null) {
      fields(r.obligation,['id','provider','cents'])
      token(r.obligation.id); token(r.obligation.provider)
      check(amount(r.obligation.cents) && r.obligation.cents>0,'Obligation requires a positive number of USD cents.')
    }
    const last=unique.get(r.key)
    const previous=deliveries.find(d=>d.key===r.key && d.version===r.version)
    const digest=ctx.hash(r)
    let status='admitted'
    if(previous) {
      if(previous.digest===digest) status='duplicate'
      else {issues.push(r.key+' · conflicting source version');status='quarantined'}
    } else if(r.version!==(last?.version??0)+1 || (last && r.observed<last.observed)) {
      issues.push(r.key+' · out-of-order update or missing version');status='quarantined'
    } else if(last && last.obligation && ctx.hash(last.obligation)!==ctx.hash(r.obligation)) {
      issues.push(r.key+' · unresolved obligation changed');status='quarantined'
    } else if(r.obligation && liabilities.has(r.obligation.id) && liabilities.get(r.obligation.id)?.key!==r.key) {
      issues.push(r.key+' · operation already belongs to another case');status='quarantined'
    }
    if(status==='admitted') {
      unique.set(r.key,r)
      if(r.obligation) liabilities.set(r.obligation.id,{...r.obligation,key:r.key})
    }
    deliveries.push({key:r.key,version:r.version,digest,status})
  }
  const pendingCents=[...liabilities.values()].reduce((sum,r)=>sum+r.cents,0)
  if(input.controls.objects!==unique.size) issues.push('Object count differs from source control.')
  if(input.controls.pendingCents!==pendingCents) issues.push('Unsettled balance differs from source control.')
  return {source,process,cutoff,objects:structuredClone([...unique.values()]),deliveries,
    controls:structuredClone(input.controls),issues,pendingCents,snapshot:ctx.hash(input),lock:ctx.hash(def)}
}

export function apply(state:Adoption,cmd:AdoptionCommand,ctx:Context) {
  const {actor,now,id}=ctx
  const action=cmd.type.slice(6),role=roleFor[action as keyof typeof roleFor]
  check(role && actorCan(actor,role,now),'Requires an active human '+role+'.')
  const stamp={id,by:actor.id,controller:actor.controller,at:now}
  if(action==='stage') {
    const packet=inspect(cmd.snapshot,ctx)
    check(!state.batches.some(b=>b.source===packet.source && b.status!=='discarded'),'Source already staged or active. Use its existing handover.')
    const b:Batch={...packet,id,staged:stamp,status:'staged',revision:1,links:[],receipts:[]}
    state.batches.push(b)
    return stamp
  }
  const b=state.batches.find(x=>x.id===cmd.batchId)
  check(b && b.revision===cmd.revision && b.snapshot===cmd.snapshotHash,'Refresh the handover and review the pinned snapshot.')
  if(action==='discard') {
    check(b.status==='staged','Only a staging copy can be discarded.')
    b.status='discarded';b.discarded=stamp
  } else if(action==='stop' || action==='admit') {
    const def=ctx.definitions.find(d=>d.object===b.process)
    check(!b.issues.length && def && b.lock===ctx.hash(def),'Resolve discrepancies and restage the current definition.')
    const current=(s:Stamp,r:string)=>ctx.actors.some(a=>a.id===s.by && a.controller===s.controller && actorCan(a,r,now))
    check(b.staged.controller!==actor.controller && current(b.staged,'owner'),'Requires a current independent source owner.')
    if(action==='stop') {
      check(b.status==='staged' && cmd.cutoff===b.cutoff,'Verify the exact final source cutoff.')
      b.stopped={...stamp,reference:text(cmd.reference),cutoff:b.cutoff}
      b.status='fenced'
    } else {
      check(b.status==='fenced' && b.stopped && current(b.stopped,'reconciler') && actor.controller!==b.stopped.controller,
        'An independent source-stop receipt is required.')
      check(cmd.stopId===b.stopped.id,'Review the final source-stop receipt.')
      b.admitted={...stamp,writerGeneration:id}
      b.status='active'
    }
  } else if(action==='open' || action==='settle') {
    check(b.status==='active' && b.admitted && cmd.generation===b.admitted.writerGeneration,'Requires current writer authority.')
    const r=b.objects.find(r=>r.key===cmd.key)
    check(r,'Unknown source record.')
    if(action==='open') {
      check(!b.links.some(l=>l.key===r.key),'Already linked to a review case.')
      check(ctx.cases && ctx.hash(ctx.definitions.find(d=>d.object===b.process)??null)===b.lock,
        'Pinned definition unavailable. Reconcile version before resuming.')
      const caseId='legacy-'+ctx.hash([b.source,r.key]).replace(/^sha256:/,'').slice(0,24)
      applyCase(ctx.cases,{type:'case.open',process:b.process,caseId,title:'Review · '+r.title},ctx)
      b.links.push({...stamp,key:r.key,caseId})
    } else {
      check(r.obligation && r.obligation.provider===cmd.provider,'Provider reference must match.')
      check(!b.receipts.some(l=>l.key===r.key),'This operation was already reconciled.')
      check(typeof cmd.outcome==='string' && ['confirmed','cancelled'].includes(cmd.outcome),'Select the provider outcome.')
      b.receipts.push({...stamp,key:r.key,provider:cmd.provider,outcome:cmd.outcome,reference:text(cmd.reference)})
    }
  } else throw new Error('Unknown handover action.')
  b.revision++
  return stamp
}
