// Migration never authorizes a process. Only an already active release may
// receive an open case, and imported process source always starts as a draft.
import {compile,apply as design} from './index.ts'
import {guard as assurance} from './assurance.ts'
import {validateDefinition} from '../cases/dispatch.ts'
import {project} from '../cases/index.ts'
import {hash,bytes} from '../kernel/index.ts'
import {validKey,verifyJwk} from '../pq/index.ts'
import {sha256} from '@noble/hashes/sha256'

import type {Definition, DesignerState} from './index.ts'
import type {CaseItem,CaseState} from '../cases/index.ts'
import type {Actor,Data} from '../types.ts'
type Manifest=ReturnType<typeof exportCommand>
type Approval={
  userId:string,type:string,digest:string,nonce:string,challenge:string,origin:string,requestId:string,
  devicePublicKey:string,deviceSignature:string,credentialId:string,assertion:{type:string,id:string,rawId:string}
}
type PackageEvent={body:{signingKid?:string,realm:string,actor:string,id:string,previous:string,command:Manifest,proof?:Approval},signature:string,digest:string}
type Package={publicKey:JsonWebKey,event:PackageEvent}
type KeyBook={publicKey:JsonWebKey,keyHistory?:{kid:string,publicKey:JsonWebKey}[]}
type Batch={
  id:string,author:string,controller:string,at:string,policy:string,plan:ReturnType<typeof preview>,
  digest:string,status:string,checkpoint:number,results:{id:string,at:string,command:string,status:string,reason:string|null}[],
  stop?:{actor:string,now:string},approval?:{actor:string,controller:string,now:string,id:string}
}
export type MigrationState={batches:Batch[],imports:{digest:string,draftId:string,pin:string,sourceRealm:string}[]}
type State={
  designer:DesignerState,cases:CaseState,migrations:MigrationState,resources?:{orders:{held:number,status:string,id:string}[]},
  work?:{missions:{id:string,reserved:number}[]}
}&Parameters<typeof validateDefinition>[0]
type Input={type:string,definition:Definition,firstParty?:boolean,file:Package,pin:string,sourceRealm:string,draftId:string,process:string,preview:string,batch:string,digest:string,checkpoint:number}
type Context={hash:typeof hash,actor:Actor,id:string,now:string,policy:string,actors:Actor[]}
function check(ok:unknown,msg:string):asserts ok {if(!ok)throw Error(msg)}
const hex=(s:unknown)=>typeof s==='string'&&/^sha256:[a-f0-9]{64}$/.test(s)
function source(state:State,process:string){
  const d=state.designer.definitions.find(d=>d.object===process)
  check(d&&process!=='process-change','Select a published business process.')
  const release=state.designer.releases.filter(r=>r.process===process).at(-1)
  const level=state.designer.drafts.find(d=>d.id===release?.draftId)?.level??'standard'
  return {definition:compile(d),packet:release?.packet??null,firstParty:!!release?.firstParty,level,suite:'ML-DSA-65'}
}
export function exportCommand(input:unknown,process:string){
  const state=input as State
  return {type:'migration.export',profile:'web5.definition/1',...source(state,process)}
}
export function pack<B,E>(source:B,event:E){
  const book=source as KeyBook,signingKid=(event as PackageEvent).body.signingKid
  const publicKey=signingKid?book.keyHistory?.find(k=>k.kid===signingKid)?.publicKey??book.publicKey:book.publicKey
  return {publicKey,event}
}
// Replay the device authorization over the exact browser assertion. The
// receiving service additionally checks WebAuthn before admitting the draft.
function deviceApproval(proof:Approval){
  const {userId,digest,nonce,origin,requestId,assertion,devicePublicKey,deviceSignature}=proof
  const challenge=btoa(String.fromCharCode(...sha256(bytes(['web5.approve.v1',userId,digest,nonce]))))
    .replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
  const message=['zweb.device/1',origin,'approve',requestId,challenge,assertion,devicePublicKey]
  return [userId,nonce,requestId].every(id=>typeof id==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(id))
    && typeof origin==='string'&&challenge===proof.challenge&&assertion?.type==='public-key'
    && !!proof.credentialId&&proof.credentialId===assertion.id&&assertion.rawId===assertion.id
    && verifyJwk({kty:'AKP',alg:'ML-DSA-65',pub:devicePublicKey},bytes(message),deviceSignature)
}
export function inspect(input:unknown,pin:string,realm:string){
  const file=input as Package
  const {publicKey:key,event}=file
  check(hex(pin)&&hash(key)===pin&&validKey(key)&&Object.keys(key).length===3,'Expected the independently trusted signing key.')
  const b=event.body, c=b.command
  check(realm&&b.realm===realm&&c.profile==='web5.definition/1'&&c.suite==='ML-DSA-65'&&c.type==='migration.export','Unexpected realm or package suite.')
  check(b.signingKid==null||b.signingKid===pin,'Signing key does not match the exporting authority.')
  check(hash(b)===event.digest&&verifyJwk(key,bytes(b),event.signature),'Package signature failed.')
  check(b.proof?.userId===b.actor&&b.proof.type==='web5.approve.v1'
    &&b.proof.digest===hash(['web5.command.v1','/api/org/command',{realm,head:b.previous,id:b.id,cmd:c}])
    &&deviceApproval(b.proof),'Package approval does not match the exported source.')
  check(['standard','enhanced','high','formal'].includes(c.level)&&hash(compile(c.definition))===hash(c.definition)&&c.definition.object!=='process-change','Unsupported definition, assurance level or process.')
  return c
}
export function init<T extends object>(state:T):asserts state is T & {migrations:MigrationState}{Object.assign(state,{migrations:{batches:[],imports:[]}})}
function row(state:State,item:CaseItem,target:Definition,now:string){
  const current=project(item,now)
  const retained:string[]=[]
  if(item.definition.objective===target.objective){
    for(const step of target.actions){
      const old=item.definition.actions.find(a=>a.id===step.id)
      if(current.facts[step.id]&&old&&hash(old)===hash(step)&&step.requires.every(r=>retained.includes(r)))retained.push(step.id)
    }
  }
  const invalidated=Object.keys(item.facts).filter(id=>!retained.includes(id)).sort()
  let blocked=null
  if(hash(item.definition)!==item.lock)blocked='Invalid source lock'
  else if(current.status!=='open'||current.denial||current.returned||current.appeal)blocked='Disposition or correction requires review'
  else if(current.effects.some(e=>e.status!=='cancelled'))blocked='Prior effects require reconciliation outside migration'
  else if(retained.length===target.actions.length)blocked='Migration cannot complete a case'
  return {id:item.id,revision:item.revision,lock:item.lock,input:hash(item),retained,invalidated,blocked}
}
function commitments(state:State){
  return {
    orders:(state.resources?.orders??[]).filter(o=>o.held>0||['dispatched','uncertain'].includes(o.status)).map(o=>({id:o.id,amount:o.held,status:o.status})),
    missions:(state.work?.missions??[]).filter(m=>m.reserved>0).map(m=>({id:m.id,amount:m.reserved}))
  }
}
export function preview(input:unknown,process:string,now:string){
  const state=input as State
  const release=source(state,process)
  const target=hash(release.definition)
  const rows=state.cases.items.filter(c=>c.definition.object===process&&c.lock!==target).map(c=>row(state,c,release.definition,now))
  return {process,target,release:hash(release),commitments:commitments(state),rows}
}
function role(actor:Actor|undefined,name:string):asserts actor is Actor{
  check(actor?.kind==='person'&&actor.controller&&actor.roles.includes(name),'Requires a human '+name+'.')
}
export function apply(snapshot:{migrations?:MigrationState},input:Data,context:unknown){
  const state=snapshot as State,cmd=input as Input,ctx=context as Context
  if(!cmd.type.startsWith('migration.'))return false
  const {actor,id,now}=ctx
  const m=state.migrations
  check(m,'Migrations unavailable in this workspace.')
  if(cmd.type==='migration.export'){
    role(actor,'publisher')
    check(!cmd.firstParty,'First-party notes cannot cross organizational boundaries.')
    check(hash(cmd)===hash(exportCommand(state,cmd.definition.object)),'Package changed. Export the active release again.')
    return true
  }
  if(cmd.type==='migration.import'){
    role(actor,'designer')
    const src=inspect(cmd.file,cmd.pin,cmd.sourceRealm)
    validateDefinition(state,src.definition)
    check(!src.firstParty&&!state.designer.drafts.some(d=>d.process===src.definition.object&&d.firstParty),
      'First-party notes cannot cross organizational boundaries.')
    check(!m.imports.some(i=>i.digest===cmd.file.event.digest),'Source package already imported.')
    design(state.designer,{type:'design.draft',draftId:cmd.draftId,definition:src.definition,process:src.definition.object,
      name:'Imported '+src.definition.object,level:src.level,reason:'Review signed source '+cmd.file.event.digest},ctx)
    m.imports.push({digest:cmd.file.event.digest,draftId:cmd.draftId,pin:cmd.pin,sourceRealm:cmd.sourceRealm})
    return true
  }
  if(cmd.type==='migration.plan'){
    role(actor,'designer')
    const plan=preview(state,cmd.process,now)
    check(plan.rows.some(r=>!r.blocked)&&cmd.preview===hash(plan),'Review an up-to-date preview with at least one eligible row.')
    const packet={id,author:actor.id,controller:actor.controller,at:now,policy:ctx.policy,plan}
    m.batches.unshift({...packet,digest:hash(packet),status:'proposed',checkpoint:0,results:[]})
    return true
  }
  const batch=m.batches.find(b=>b.id===cmd.batch)
  check(batch&&batch.digest===cmd.digest&&['proposed','running'].includes(batch.status),'Unknown, stale or closed batch.')
  if(cmd.type==='migration.stop'){
    role(actor,'publisher')
    batch.status='stopped'
    batch.stop={actor:actor.id,now}
    return true
  }
  const {plan}=batch
  assurance(state,{type:'case.open',process:plan.process},ctx)
  const release=source(state,plan.process)
  check(hash(release)===plan.release&&ctx.policy===batch.policy,'Release or authority changed. Replan remaining cases.')
  const author=ctx.actors.find(a=>a.id===batch.author)
  role(author,'designer')
  check(author.controller===batch.controller,'Author control changed.')
  role(actor,'publisher')
  check(actor.controller!==author.controller,'An independent publisher must approve the migration.')
  if(cmd.type==='migration.approve'){
    check(batch.status==='proposed'&&hash(preview(state,plan.process,now))===hash(plan),'Preview changed. Prepare another plan.')
    batch.approval={actor:actor.id,controller:actor.controller,now,id}
    batch.status='running'
    return true
  }
  check(cmd.type==='migration.next'&&batch.status==='running'&&batch.checkpoint===cmd.checkpoint,'Stale checkpoint or missing approval.')
  check(batch.approval && actor.id===batch.approval.actor&&actor.controller===batch.approval.controller,'Only the approving publisher can advance this batch.')
  check(hash(commitments(state))===hash(plan.commitments),'Outstanding reservations changed. Replan the remaining cases.')
  const r=plan.rows[batch.checkpoint]
  const item=state.cases.items.find(c=>c.id===r.id)
  const result={id:r.id,at:now,command:id,status:'skipped',reason:r.blocked}
  if(!item||hash(row(state,item,release.definition,now))!==hash(r))result.reason='Source case changed. Replan.'
  if(item&&!result.reason){
    check((item.assurance==='first-party')===release.firstParty,'Assurance mode changed.')
    validateDefinition(state,release.definition)
    item.definition=structuredClone(release.definition)
    item.lock=plan.target
    for(const key of r.invalidated)delete item.facts[key]
    item.updatedAt=now
    item.revision++
    const migrated={id,type:'case.migrate',action:'migrate',actor:actor.id,controller:actor.controller,caseId:r.id,
      evidence:batch.digest,revision:item.revision,at:now,outcome:'migrated',support:r.retained.map(k=>item.facts[k].id),
      invalidated:r.invalidated,from:r.lock,to:item.lock}
    item.history.push(migrated)
    item.status='open'
    result.status='migrated'
  }
  batch.results.push(result)
  batch.checkpoint++
  if(batch.checkpoint===plan.rows.length)batch.status='finished'
  return true
}
