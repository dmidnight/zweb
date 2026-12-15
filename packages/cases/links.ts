import type {CaseState, CaseItem, Command, Context, Link, Actor} from './index.ts'

type Slot=Omit<Link,'eventId'>
type Revision={process:string;firstParty?:boolean}
type DesignerState={designer?:{drafts?:Revision[];releases?:Revision[]}}
interface LinkState extends DesignerState {cases:CaseState}
type LinkCommand=Command & {links?:Link[];eventId?:string}
type LinkContext=Pick<Context,'id'|'now'> & {actor:Actor}

// Cross-case dependencies are exact versions. The slot remains mandatory
// through later corrections. Re-acceptance never silently picks new support.
import {project,invalidate,updateStatus} from './index.ts'

export function init() {} // Empty cases carry no relationship metadata.

function check(ok:unknown,message:string):asserts ok{
  if(!ok)throw Error(message)
}
const slot=({caseId,action}:Slot)=>JSON.stringify([caseId,action])
const reliant=(cmd:LinkCommand):cmd is LinkCommand&Slot=>cmd.type==='case.act' && cmd.outcome!=='return'

export function firstParty(state:DesignerState,item:{assurance?:string;definition:{object:string}}){
  return item.assurance==='first-party'||(['drafts','releases'] as const).some(k=>state.designer?.[k]?.some(d=>d.process===item.definition.object && d.firstParty))
}

function inspect(state:LinkState,cmd:LinkCommand&Slot,ctx:LinkContext){
  const cases=new Map(state.cases.items.map(c=>[c.id,c]))
  const item=cases.get(cmd.caseId)
  const links=cmd.links===undefined?[]:cmd.links
  check(item && Array.isArray(links) && links.length<=24,'Expected at most 24 linked facts.')
  if(links.length)check(!firstParty(state,item),'First-party cases cannot rely on external cases.')
  const slots=new Set()
  const pins:Link[]=[]
  const seen=new Set()
  const queue:Slot[]=[]
  for(const link of links){
    check(link && link.caseId!==item.id && typeof link.action==='string' &&
      typeof link.eventId==='string' && link.eventId && !slots.has(slot(link)),'Invalid or duplicate evidence link.')
    const source=cases.get(link.caseId)
    if(source)check(!firstParty(state,source),'First-party evidence cannot authorize another case.')
    const fact=source && project(source,ctx.now).facts[link.action]
    check(source && fact?.id===link.eventId,'Linked evidence changed, expired or unavailable. Refresh the case.')
    slots.add(slot(link))
    queue.push(link)
    pins.push({caseId:source.id,action:fact.action,eventId:fact.id})
  }
  for(const prev of item.requiredLinks?.[cmd.action]??[])check(slots.has(slot(prev)),'Provide fresh versions of all linked evidence.')
  // Walk both local and foreign parents. A new edge to an indirect child
  // would make that child stale as soon as this replacement commits.
  let until=Infinity
  for(let i=0;i<queue.length;i++){
    const ref=queue[i]
    if(seen.has(slot(ref)))continue
    seen.add(slot(ref))
    check(slot(ref)!==slot(cmd),'Cyclic case dependency.')
    const source=cases.get(ref.caseId)
    check(source,'Linked case not found.')
    const fact=source.facts[ref.action]
    if(fact?.validUntil)until=Math.min(until,Date.parse(fact.validUntil))
    const action=source.definition.actions.find(a=>a.id===ref.action)
    check(action,'Linked action not found.')
    for(const parent of action.requires)
      queue.push({caseId:source.id,action:parent})
    queue.push(...(source.requiredLinks?.[ref.action]??[]))
  }
  return {pins,until}
}

function withdraw(item:CaseItem,seeds:string[],ctx:LinkContext,reason:string,explicit=false){
  const prior=Object.values(item.facts)
  invalidate(item,seeds)
  const invalidated=prior.filter(f=>!item.facts[f.action]).map(f=>f.action).sort()
  item.updatedAt=ctx.now
  item.history.push({id:explicit?ctx.id:'linked:'+ctx.id+':'+item.id+':'+item.revision,
    caseId:item.id,type:explicit?'case.revoke':'case.invalidate',action:explicit?'revoke':'linked evidence',
    actor:ctx.actor.id,controller:ctx.actor.controller,at:ctx.now,revision:++item.revision,
    outcome:explicit?'revoked':'invalidated',evidence:reason,support:seeds,invalidated})
  updateStatus(item)
}

export function apply(state:LinkState,cmd:LinkCommand,ctx:LinkContext){
  if(cmd.links!==undefined)check(reliant(cmd),'Only accepted facts and decisions can link evidence.')
  if(reliant(cmd))inspect(state,cmd,ctx)
  if(cmd.type!=='case.revoke')return false
  const item=state.cases.items.find(c=>c.id===cmd.caseId)
  check(item && cmd.action && item.revision===cmd.revision,'Stale case revision.')
  const fact=project(item,ctx.now).facts[cmd.action]
  check(fact?.id && fact.id===cmd.eventId,'Evidence is no longer current.')
  const actor=ctx.actor
  check(actor.kind==='person' && !actor.revoked && !actor.suspended && actor.active!==false &&
    (actor.id===fact.actor || actor.roles.includes('steward')),'Only the issuing person or a steward can revoke evidence.')
  check(typeof cmd.evidence==='string' && cmd.evidence.trim() && cmd.evidence.length<=16384,'Provide a reason for revocation.')
  withdraw(item,[fact.id],ctx,cmd.evidence.trim(),true)
  return true
}

export function afterApply(state:LinkState,cmd:LinkCommand,ctx:LinkContext){
  const items=state.cases.items
  if(reliant(cmd) && cmd.links?.length){
    const {pins,until}=inspect(state,cmd,ctx)
    const item=items.find(c=>c.id===cmd.caseId)
    check(item,'Case not found.')
    const fact=cmd.outcome==='deny'?item.denial:item.facts[cmd.action]
    check(fact?.id===ctx.id,'Linked evidence was not accepted.')
    fact.links=pins
    if(until<Infinity && (!fact.validUntil || Date.parse(fact.validUntil)>until))
      fact.validUntil=new Date(until).toISOString()
    Object.assign(item.history.at(-1)!,fact)
    item.requiredLinks??={}
    item.requiredLinks[cmd.action]=pins.map(({caseId,action})=>({caseId,action}))
  }
  if(!items.some(c=>c.requiredLinks))return
  // Compute the fixed point on the authority's current state. Projections
  // between commands already enforce the inherited earliest expiry above.
  let changed
  do{
    changed=false
    const current=new Map(items.map(c=>[c.id,project(c,ctx.now).facts]))
    for(const item of items){
      const stale=Object.values(item.facts).filter(f=>f.links?.some(link=>
        current.get(link.caseId)?.[link.action]?.id!==link.eventId))
      if(!stale.length)continue
      withdraw(item,stale.map(f=>f.id),ctx,'Linked evidence withdrawn, superseded or expired.',false)
      changed=true
    }
  }while(changed)
}
