import type {CaseState,Hash, Actor, Definition, Command} from './index.ts'

type PublicKey={kty:string;crv:string;x:string;y:string}
type Receipt={operation:string;digest:string;outcome:string;reference:string;signature:string}
interface Route {kind:string;url:string;publicKey:PublicKey;actor:string;at:string}
interface OutboxEntry {
  operation:string;caseId:string;effectId:string;controller:string;policy:string
  kind:string;fence:number;status:string;until:string|null;worker?:string
  receipts?:Receipt[];closedAt?:string;release?:string;releasedAt?:string
  payload?:{operation:string;kind:string;caseId:string;action:string;outcome:string;evidence:string;fence:number;release:string}
}
export interface Dispatch {realm:string;routes:Route[];outbox:OutboxEntry[]}
interface State {cases:CaseState;dispatch:Dispatch}
interface DispatchCommand extends Command {
  url?:string; publicKey?:PublicKey; kind?:string; fence?:number; receipt?:Receipt
}
interface DispatchContext {actor:Actor;actors:Actor[];now:string;hash:Hash;id:string;policy:string}

// The signed case event creates an intent. A lease alone never permits I/O.
import {p256} from '@noble/curves/p256'
import {hexToBytes} from '@noble/hashes/utils'
import {project} from './index.ts'

function check(ok:unknown,message:string):asserts ok {if(!ok)throw Error(message)}
const decode=(x:string)=>Uint8Array.from(atob(x.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
function point(key:PublicKey){
  check(key?.kty==='EC' && key.crv==='P-256' && Object.keys(key).every(k=>['kty','crv','x','y'].includes(k))
    && [key.x,key.y].every(v=>typeof v==='string' && /^[a-zA-Z0-9_-]{43}$/.test(v)),'Use a public P-256 JWK with kty, crv, x and y only.')
  const bytes=Uint8Array.of(4,...decode(key.x),...decode(key.y))
  p256.ProjectivePoint.fromHex(bytes).assertValidity()
  return bytes
}
export function init(state:{dispatch?:Dispatch},_user:unknown,{realm}:{realm:string}){
  state.dispatch={realm,routes:[],outbox:[]}
}
const route=(state:Pick<State,'dispatch'>,kind:string)=>state.dispatch.routes.find(r=>r.kind===kind)
export function validateDefinition(state:Pick<State,'dispatch'>,d:Pick<Definition,'actions'>){
  for(const a of d.actions)if(a.effect){
    check(a.kind==='person','External delivery requires a human authorization step.')
    check(state.dispatch&&route(state,a.effect),'Register delivery route '+a.effect+' before publishing.')
  }
}
const eligible=(actor:Actor,entry:OutboxEntry):actor is Actor & {scope:NonNullable<Actor['scope']>}=>actor && ['agent','system'].includes(actor.kind)
  && actor.roles.includes('runner') && actor.controller!==entry.controller
  && !!actor.scope?.actions?.some(a=>a.startsWith('dispatch.'))
  && Array.isArray(actor.scope?.caseIds) && actor.scope.caseIds.includes(entry.caseId)
function current(state:State,entry:OutboxEntry,now:string){
  const item=state.cases.items.find(i=>i.id===entry.caseId)
  check(item,'Delivery case missing.')
  const effect=project(item,now).effects.find(e=>e.id===entry.effectId)
  check(effect,'Delivery effect missing.')
  return effect
}
export function effects(state:State,actor:Actor,now=new Date().toISOString()){
  return (state.dispatch?.outbox??[]).flatMap(entry=>{
    if(!eligible(actor,entry))return []
    const reversal=entry.status==='confirmed'&&current(state,entry,now).status==='reconciliation'
    if(!reversal&&!['queued','leased','sent'].includes(entry.status))return []
    const leased=entry.status==='leased'&&entry.until!==null&&entry.until>now
    if(leased&&actor.id!==entry.worker)return []
    const released=entry.status==='sent'||reversal
    if(released&&!actor.scope.actions.includes('dispatch.receipt'))return []
    if(!released&&current(state,entry,now).status!=='queued')return []
    const {caseId,effectId,kind,operation,fence,until}=entry
    // Release must be observed in the response to this worker's own release.
    // A subsequent read after a crash authorizes lookup only (never resend).
    return [{caseId,effectId,kind,operation,fence,until,url:route(state,kind)!.url,
      status:reversal?'reconciliation':released?'sent':leased?'leased':'queued',...(released?{payload:actor.id===entry.worker?entry.payload:undefined,release:entry.release}:{})}]
  })
}
function validateReceipt(receipt:Receipt|undefined,entry:OutboxEntry,target:Route,hash:Hash):asserts receipt is Receipt{
  check(receipt?.operation===entry.operation && receipt.digest===hash(entry.payload)
    && ['confirmed','cancelled'].includes(receipt.outcome) && typeof receipt.reference==='string'
    && receipt.reference.length>0 && receipt.reference.length<=256 && typeof receipt.signature==='string'
    && /^[\w-]{86}$/.test(receipt.signature),'Invalid provider receipt.')
  const {signature,...data}=receipt
  check(Object.keys(data).length===4,'Unsupported receipt field.')
  check(p256.verify(decode(signature),hexToBytes(hash(data).slice(7)),point(target.publicKey),{lowS:false}),
    'Receipt signature mismatch.')
}
export function apply(state:State,cmd:DispatchCommand,ctx:DispatchContext){
  if(cmd.type==='case.effect')check(cmd.outcome==='cancel' && state.dispatch?.outbox.some(e=>
    e.caseId===cmd.caseId && e.effectId===cmd.effectId && ['queued','leased'].includes(e.status)),
    'External outcomes require a signed provider receipt.')
  if(!cmd.type.startsWith('dispatch.'))return false
  const {actor,now,hash,id}=ctx
  const {outbox,routes}=state.dispatch
  if(cmd.type==='dispatch.route'){
    check(actor.kind==='person'&&actor.roles.includes('owner'),'Owner approval required.')
    check(typeof cmd.kind==='string'&&/^[a-z][a-z0-9-]{0,63}$/.test(cmd.kind)&&!route(state,cmd.kind),'Choose a unique lowercase route ID.')
    check(cmd.url && cmd.publicKey,'URL and public key required.')
    const url=new URL(cmd.url)
    check(url.protocol==='https:'&&!url.username&&!url.password&&!url.search&&!url.hash&&url.href===cmd.url&&cmd.url.length<1024,
      'Use a canonical HTTPS endpoint without credentials or query parameters.')
    point(cmd.publicKey)
    routes.push({kind:cmd.kind,url:cmd.url,publicKey:cmd.publicKey,actor:actor.id,at:now})
    return true
  }
  const entry=outbox.find(e=>e.caseId===cmd.caseId&&e.effectId===cmd.effectId)
  check(entry && eligible(actor,entry)&&actor.scope.actions.includes(cmd.type),'Independent delivery worker and explicit case grant required.')
  const item=state.cases.items.find(i=>i.id===entry.caseId)
  check(item,'Delivery case missing.')
  const effect=item.effects.find(e=>e.id===entry.effectId)
  check(effect,'Delivery effect missing.')
  if(cmd.type==='dispatch.receipt'){
    const superseded=current(state,entry,now).superseded
    check((entry.status==='sent'||(entry.status==='confirmed'&&superseded&&cmd.receipt?.outcome==='cancelled'))&&cmd.fence===entry.fence,'No matching send attempt.')
    validateReceipt(cmd.receipt,entry,route(state,entry.kind)!,hash)
    entry.status=cmd.receipt.outcome
    entry.receipts=[...(entry.receipts??[]),cmd.receipt]
    entry.closedAt=now
    effect.status=superseded&&entry.status==='confirmed'?'reconciliation':entry.status
    effect.updatedAt=now
    effect.receipts.push(id)
    return true
  }
  check(current(state,entry,now).status==='queued','Delivery blocked by a correction or expiry.')
  const source=item.history.find(event=>event.id===entry.effectId)
  check(source?.role,'Missing authorizing event.')
  const principal=ctx.actors.find(a=>a.id===source.actor)
  check(principal?.roles.includes(source.role!)&&principal.controller===entry.controller,
    'The authorizing office has changed.')
  check(entry.policy===ctx.policy,'Authority changed. Cancel this intent and renew authorization.')
  if(cmd.type==='dispatch.claim'){
    check(entry.status==='queued'||(entry.status==='leased'&&entry.until!==null&&entry.until<=now),'Delivery unavailable.')
    Object.assign(entry,{worker:actor.id,status:'leased',until:new Date(Date.parse(now)+60000).toISOString(),fence:entry.fence+1})
    return true
  }
  check(cmd.type==='dispatch.release'&&entry.status==='leased'&&entry.until!==null&&entry.until>now&&cmd.fence===entry.fence&&entry.worker===actor.id,
    'Invalid or expired delivery fence.')
  entry.status='sent'
  entry.release=id
  entry.releasedAt=now
  entry.payload={operation:entry.operation,kind:entry.kind,caseId:item.id,action:source.action,
    outcome:source.outcome,evidence:source.evidence,fence:entry.fence,release:id}
  // No subsequent retry is allowed to send again, even after a transport error.
  effect.status='uncertain'
  effect.updatedAt=now
  return true
}
export function afterApply(state:State,_cmd:Command,ctx:DispatchContext){
  if(!state.dispatch)return
  const {outbox,realm}=state.dispatch
  for(const item of state.cases.items)for(const effect of item.effects){
    const row=outbox.find(e=>e.effectId===effect.id && e.caseId===item.id)
    if(row){
      if(['queued','leased'].includes(row.status)&&effect.status==='cancelled')row.status='cancelled'
      continue
    }
    if(effect.id!==ctx.id||effect.status!=='queued')continue
    const target=route(state,effect.kind)
    check(target,'Register delivery route '+effect.kind+' before approving this action.')
    const operation=ctx.hash({realm,caseId:item.id,lock:item.lock,source:item.history.find(h=>h.id===effect.id),target})
    outbox.push({operation,caseId:item.id,effectId:effect.id,controller:effect.controller,
      policy:ctx.policy,kind:effect.kind,fence:0,status:'queued',until:null})
  }
}
