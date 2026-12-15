export interface Actor {
  id:string; controller:string; kind:string; roles:string[]; active?:boolean; revoked?:boolean
  suspended?:boolean; validFrom?:string; validUntil?:string
  scope?:{actions:string[];caseIds:string[]}
}
export interface Action {
  id:string; kind:'person'|'agent'|'system'; role:string; evidence:string[]; requires:string[]; independentOf:string[]; effect?:string
}
export interface Definition {profile:string; object:string; actions:Action[]; objective?:string}
export interface Link {caseId:string; action:string; eventId:string}
export interface Event {
  id:string; caseId:string; type:string; action:string; actor:string; controller:string
  at:string; revision:number; evidence:string; support:string[]; invalidated:string[]; outcome:string
  validUntil?:string; effectId?:string; role?:string; profiles?:string[]; readRevision?:number; links?:Link[]
}
export interface Effect {
  id:string; source:string; action:string; kind:string; status:string; actor:string; controller:string
  at:string; receipts:string[]; superseded?:boolean; updatedAt?:string
}
export interface CaseItem {
  id:string; title:string; definition:Definition; lock:string; openedBy:string; createdAt:string
  history:Event[]; revision:number; facts:Record<string,Event>; status:string; effects:Effect[]
  updatedAt?:string; denial?:Event|null; returned?:Event|null
  appeal?:(Event & {excluded:string[];resolution?:string})|null
  requiredLinks?:Record<string,Omit<Link,'eventId'>[]>; assurance?:string
}
export interface CaseState {items:CaseItem[]}
export interface Command {
  type:string; caseId?:string; process?:string; title?:string; revision?:number; action?:string
  evidence?:string; support?:string[]; outcome?:string; validUntil?:string; effectId?:string
}
export type Hash=(value:unknown)=>string
export interface Context {
  id:string; now:string; actor:Actor|undefined; definitions?:Definition[]; hash:Hash
}
type Decision=ReturnType<typeof gate>

// Compact process/1 evaluator. The enclosing authority authenticates the actor,
// supplies the clock and definition registry, and persists the transaction.
// No network I/O, wall clock reads, provider calls or randomness during apply.
const NAME = /^[a-z][a-z0-9-]{0,62}$/
const ID = /^[A-Za-z0-9_-]{1,128}$/
const kinds = new Set(['agent', 'system', 'person'])

export function initial():CaseState {
  return { items: [] }
}

function requireThat(ok:unknown, message:string, code = 'invalid'):asserts ok {
  if (!ok) throw Object.assign(new Error(message), {code})
}

function text(value:unknown, field:string, max = 16384) {
  requireThat(typeof value === 'string' && value.trim() && value.length <= max,
    field + ' is required (maximum ' + max + ' characters).')
  return value.trim()
}

function instant(value:unknown) {
  requireThat(typeof value === 'string' && /T.*(Z|[+-]\d\d:\d\d)$/.test(value) &&
    Number.isFinite(Date.parse(value)), 'Provide a timestamp with a time zone.')
  return Date.parse(value)
}

function checkedDefinition(definition:Definition|undefined) {
  const keys = (xs:unknown) => Array.isArray(xs) && xs.every(x=>typeof x === 'string' && NAME.test(x)) &&
    new Set(xs).size === xs.length
  requireThat(definition?.profile === 'process/1' && keys([definition.object]) &&
    Array.isArray(definition.actions) && definition.actions.length > 0 &&
    definition.actions.length <= 128 && keys(definition.actions.map(a=>a?.id)), 'Invalid process definition.')
  const indexed = new Map(definition.actions.map(a=>[a.id,a]))
  const seen = new Map<string, Set<string>>()
  function visit(id:string, stack = new Set<string>()): Set<string> {
    if (seen.has(id)) return seen.get(id)!
    const a = indexed.get(id)
    requireThat(a && !stack.has(id), 'Unknown or cyclic requirement at ' + id)
    requireThat(keys([a.role]) && kinds.has(a.kind) && keys(a.evidence) &&
      a.evidence.length && keys(a.requires) && keys(a.independentOf) &&
      (a.effect === undefined || keys([a.effect])), 'Invalid rule for ' + id)
    stack.add(id)
    const parents = new Set(a.requires)
    for (const dep of a.requires) {
      for (const ancestor of visit(dep,stack)) parents.add(ancestor)
    }
    stack.delete(id)
    requireThat(a.independentOf.every(n=>parents.has(n)), 'Reviewer requires supporting evidence for ' + id)
    seen.set(id,parents)
    return parents
  }
  for (const id of indexed.keys()) visit(id)
  return structuredClone(definition)
}

function find(state:CaseState, id:string) {
  const item = state.items.find(c=>c.id===id)
  requireThat(item, 'Case not found.', 'not-found')
  return item
}

function active(actor:Actor|undefined, now:number):actor is Actor {
  return !!(actor?.id && kinds.has(actor.kind) && actor.controller &&
    actor.active !== false && !actor.revoked && !actor.suspended &&
    (!actor.validFrom || Date.parse(actor.validFrom)<=now) &&
    (!actor.validUntil || now<Date.parse(actor.validUntil)))
}

function role(actor:Actor, name:string) {
  return Array.isArray(actor?.roles) && actor.roles.includes(name)
}

// Facts point at exact event IDs. Withdraw only the replaced or expired
// observations and their transitive dependents, never an unrelated branch.
export function invalidate(item:CaseItem, seeds:Iterable<string>) {
  const removed = new Set(seeds)
  let changed
  do {
    changed = false
    for (const fact of Object.values(item.facts)) {
      if (removed.has(fact.id) || fact.support.some(id=>removed.has(id))) {
        removed.add(fact.id)
        delete item.facts[fact.action]
        changed = true
      }
    }
  } while (changed)
  for (const effect of item.effects) {
    if (removed.has(effect.source) && !effect.superseded) {
      effect.superseded=true
      if (effect.status==='queued') effect.status='cancelled'
      else if (effect.status!=='cancelled') effect.status='reconciliation'
    }
  }
}

export function updateStatus(item:CaseItem) {
  if (item.appeal?.outcome==='pending') item.status='appealed'
  else if (item.denial) item.status='denied'
  else if (item.returned) item.status='returned'
  else item.status=Object.keys(item.facts).length===item.definition.actions.length ? 'completed' : 'open'
}

// Contextual projection for read-only consumers. Past decisions remain intact.
export function project<T extends CaseItem>(item:T, now:string):T {
  const at=instant(now)
  const projected={...item, facts:{...item.facts}, effects:item.effects.map(e=>({...e}))}
  const expired=Object.values(projected.facts)
    .filter(f=>f.validUntil && at>=Date.parse(f.validUntil)).map(f=>f.id)
  if (expired.length) invalidate(projected,expired)
  updateStatus(projected)
  return projected
}

function gate(item:CaseItem, step:Action, actor:Actor|undefined, now:number) {
  const support=step.requires.map(id=>item.facts[id]?.id).filter(Boolean)
  const missing=step.requires.filter(id=>!Object.hasOwn(item.facts,id))
  const outcomes=['accept']
  if (step.requires.length) outcomes.push('return')
  if (step.kind==='person' && step.requires.length) outcomes.push('deny')
  let reason=''
  if (item.denial) reason='A disposition is on record. Reopen through independent appeal.'
  else if (missing.length) reason='Requires '+missing.join(', ')+'.'
  else if (item.returned?.action===step.id &&
    item.returned.support.every(id=>support.includes(id))) reason='Revise supporting evidence before resubmission.'
  else if (!active(actor,now)) reason='An active assignment and known controller are required.'
  else if (step.kind!==actor.kind || !role(actor,step.role)) reason='Requires '+step.kind+' role '+step.role+'.'
  else if (step.independentOf.some(id=>!item.facts[id]?.controller ||
    item.facts[id].controller===actor.controller || item.facts[id].actor===actor.id))
    reason='Requires a controller independent of '+step.independentOf.join(', ')+'.'
  else if (step.effect && item.effects.some(e=>e.action===step.id &&
    ['uncertain','reconciliation'].includes(e.status))) reason='Reconcile the prior effect before authorizing another.'
  else if (step.effect && item.effects.some(e=>e.source===item.facts[step.id]?.id &&
    e.status==='confirmed')) reason='Revise supporting evidence and reconcile the confirmed effect first.'
  return {...step,eligible:!reason,reason,support,outcomes,current:Object.hasOwn(item.facts,step.id)}
}

export function available(state:CaseState, caseId:string, ctx:{actor?:Actor;now?:string}) {
  const now=ctx.now ?? new Date().toISOString()
  const item=project(find(state,caseId),now)
  return item.definition.actions.map(step=>gate(item,step,ctx.actor,instant(now)))
}

export function permissions(original:CaseItem, actor:Actor|undefined, now = new Date().toISOString()) {
  const item=project(original,now)
  const isActive=active(actor,instant(now))
  const denial=item.denial
  const appeal=!!(isActive && denial && !item.appeal && actor.controller!==denial.controller &&
    (actor.id===item.openedBy || actor.kind==='person' && Object.values(item.facts).some(e=>e.actor===actor.id &&
      e.type==='case.act' && e.outcome==='accept' && !e.support.length)))
  const resolve=!!(isActive && item.appeal?.outcome==='pending' && actor.kind==='person' &&
    role(actor,'appeals') && !item.appeal.excluded.includes(actor.controller))
  const effects=Object.fromEntries(item.effects.map(e=>{
    let choices:string[]=[]
    if (isActive && role(actor,'reconciler') && actor.controller!==e.controller) {
      if (e.status==='queued') choices=['confirm','uncertain','cancel']
      if (e.status==='uncertain' || e.status==='reconciliation') choices=['confirm','cancel']
    }
    return [e.id,choices]
  }))
  return {appeal,resolve,effects}
}

function checkRevision(item:CaseItem, cmd:Command, decision?:Decision) {
  if (cmd.revision===item.revision) return
  // Only dependency-pinned, non-dispositive sibling results can merge.
  // The parent head remains strict for decisions, corrections and effects.
  requireThat(cmd.revision!==undefined && Number.isSafeInteger(cmd.revision) && cmd.revision>0 &&
    cmd.revision<item.revision && decision && !decision.effect &&
    !decision.current && decision.support.length && Array.isArray(cmd.support) &&
    decision.kind!=='person' && (cmd.outcome??'accept')==='accept' &&
    item.history.filter(e=>e.revision>cmd.revision!).every(e=>
      e.type==='case.act' && e.outcome==='accept' && e.action!==cmd.action &&
      !e.invalidated.length && !e.effectId && !decision.support.includes(e.id)),
    'Stale case revision. Refresh and review the current evidence.', 'stale')
}

function addEffect(item:CaseItem, event:Event, kind:string) {
  event.effectId=event.id
  item.effects.push({id:event.id,source:event.id,action:event.action,kind,
    status:'queued',actor:event.actor,controller:event.controller,at:event.at,receipts:[]})
}

function act(item:CaseItem, cmd:Command, event:Event, decision:Decision, ctx:Context) {
  requireThat(decision.eligible,decision.reason,'blocked')
  if (cmd.support!==undefined) {
    requireThat(Array.isArray(cmd.support) && decision.support.length===cmd.support.length &&
      decision.support.every((id,i)=>id===cmd.support![i]),'Stale supporting evidence.','stale')
  }
  event.outcome=cmd.outcome??'accept'
  requireThat(decision.outcomes.includes(event.outcome),'Unsupported action outcome.')
  event.action=decision.id
  event.support=decision.support
  event.role=decision.role
  event.profiles=decision.evidence
  event.readRevision=cmd.revision
  if (cmd.validUntil!==undefined) {
    const end=instant(cmd.validUntil)
    requireThat(end>instant(ctx.now),'Evidence already expired.')
    event.validUntil=new Date(end).toISOString()
  }
  const prior=decision.current && item.facts[event.action]
  if (prior) invalidate(item,[prior.id])
  if (event.outcome==='accept') {
    item.facts[event.action]=event
    if (item.returned && (item.returned.action===event.action ||
       item.returned.support.some(id=>!Object.values(item.facts).some(f=>f.id===id)))) item.returned=null
    if (decision.effect) {
      requireThat(!item.effects.some(e=>e.action===event.action &&
        e.status==='reconciliation'),'Reconcile the prior effect before authorizing another.','blocked')
      addEffect(item,event,decision.effect)
    }
  } else if (event.outcome==='return') {
    item.returned=event
  } else {
    item.denial=event
    item.appeal=null
    if (decision.effect) addEffect(item,event,'decision-notice')
  }
}

function special(item:CaseItem,cmd:Command,event:Event,ctx:Context) {
  const access=permissions(item,ctx.actor,ctx.now)
  if (cmd.type==='case.appeal') {
    requireThat(access.appeal && item.denial,'Only a participant can appeal an open denial.','forbidden')
    event.support=[item.denial.id]
    event.outcome='pending'
    const chain=new Set([item.denial.id])
    for (const e of [...item.history].reverse()) {
      if (chain.has(e.id)) for (const id of e.support) chain.add(id)
    }
    item.appeal={...event,excluded:[...new Set([event.controller,
      ...item.history.filter(e=>chain.has(e.id)).map(e=>e.controller)])]}
  } else if (cmd.type==='case.resolve') {
    requireThat(access.resolve && item.appeal && item.denial,'An independent appeals officer is required.','forbidden')
    requireThat(cmd.outcome && ['reopen','affirm'].includes(cmd.outcome),'Select an appeal disposition.')
    event.support=[item.appeal.id,item.denial.id]
    event.outcome=cmd.outcome
    item.appeal={...item.appeal,outcome:event.outcome,resolution:event.id}
    if (event.outcome==='reopen') {
      item.returned=item.denial
      item.denial=null
    }
  } else if (cmd.type==='case.effect') {
    const effect=item.effects.find(e=>e.id===cmd.effectId)
    requireThat(effect && cmd.effectId && cmd.outcome && access.effects[cmd.effectId]?.includes(cmd.outcome),
      'An independent reconciler and an unsettled delivery are required.','forbidden')
    event.support=[effect.source]
    event.outcome=cmd.outcome
    event.effectId=effect.id
    effect.receipts.push(event.id)
    effect.status=({confirm:'confirmed',cancel:'cancelled',uncertain:'uncertain'} as Record<string,string>)[cmd.outcome]
    effect.updatedAt=event.at
  } else throw new Error('Unknown case command.')
}

export function apply(state:CaseState, cmd:Command, ctx:Context) {
  const {id,actor,now}=ctx
  const time=instant(now)
  requireThat(active(actor,time),'A current principal with a known controller is required.','forbidden')
  requireThat(typeof id==='string' && id.length,'Missing request ID.')
  const opening=cmd.type==='case.open'
  const caseId=opening ? cmd.caseId??id : cmd.caseId
  requireThat(typeof caseId==='string' && ID.test(caseId),'Invalid case ID.')
  let item:CaseItem,original:CaseItem
  if (opening) {
    requireThat(!state.items.some(c=>c.id===caseId),'Case ID already exists.','conflict')
    const definition=checkedDefinition(ctx.definitions?.find(d=>d.object===cmd.process))
    const title=text(cmd.title,'Case title',180)
    item={id:caseId,title,definition,lock:ctx.hash(definition),openedBy:actor.id,
      createdAt:now,history:[],revision:0,facts:{},status:'open',effects:[]}
  } else {
    original=find(state,caseId)
    requireThat(!original.history.some(e=>e.id===id),'Duplicate request ID.','conflict')
    requireThat(time>=instant(original.updatedAt),'Clock predates case history.')
    item=project(original,now)
    item.effects=item.effects.map(e=>({...e,receipts:[...e.receipts]}))
    requireThat(ctx.hash(item.definition)===item.lock,'Pinned process does not match its lock.')
  }

  const event:Event={id,caseId,type:cmd.type,action:cmd.type.slice(5),actor:actor.id,
    controller:actor.controller,at:now,revision:item.revision+1,evidence:opening?item.title:text(cmd.evidence,'Evidence'),
    support:[],invalidated:[],outcome:'open'}
  if (!opening) {
    let decision
    if (cmd.type==='case.act') {
      const step=item.definition.actions.find(a=>a.id===cmd.action)
      requireThat(step,'Unknown action.')
      decision=gate(item,step,actor,time)
    }
    checkRevision(item,cmd,decision)
    if (decision) act(item,cmd,event,decision,ctx)
    else special(item,cmd,event,ctx)
    event.invalidated=Object.values(original!.facts)
      .filter(f=>item.facts[f.action]?.id!==f.id).map(f=>f.action).sort()
  }
  item.revision=event.revision
  item.updatedAt=now
  item.history=[...item.history,event]
  updateStatus(item)
  if (opening) state.items.push(item)
  else Object.assign(original!,item)
  return event
}
