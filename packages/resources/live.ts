import type {Command,Actor} from '../types.ts'
import type {Account,ResourceState,ResourceContext,Mandate,Report} from './index.ts'

type Cutoff={
  mandate:string,custodian:string,controller:string,emergency:string,method:string,freezeRoute:string,
  at:string,deadline:string,
  confirmed?:{id:string,actor:string,controller:string,at:string,evidence:string,escalation:unknown}
}
type DraftAccount=Account & {
  endsAt:string,cutoffs:Cutoff[],reports:Report[],history:Mandate[],closedSequence?:number
}
export type LiveAccount=DraftAccount & {mandate:Mandate,provider:string}
export type LiveResources=ResourceState<LiveAccount>
type Workspace={
  governance:{
    actors:Actor[],epochs:Record<string,number>,
    inquiries:{status:string,role:string,to:string,coveredAt?:string,until?:string|null}[]
  },
  resources:LiveResources
}

// Decisions here are signed journal entries. No account balance can be fabricated
// from a spending limit and no instruction moves external funds.
import {account,apply as ledger,latest,frozen} from './index.ts'
import {actorsAt,epoch} from '../governance/index.ts'

const hour=3600000
function check(ok:unknown,msg:string):asserts ok{if(!ok)throw Error(msg)}
function text(v:unknown){
  check(typeof v==='string'&&v.trim()&&v.length<=500,'Provide evidence or a reference (up to 500 characters).')
  return v.trim()
}
function number(n:unknown,min=1,max=1e12){
  check(typeof n==='number'&&Number.isSafeInteger(n)&&n>=min&&n<=max,'Quantity must be an integer within the allowed range.')
  return n
}

export function init<T extends object>(state:T):asserts state is T & {resources:LiveResources}{
  Object.assign(state,{resources:{accounts:[],orders:[],journal:[],receipts:[]}})
}

function incident(a:LiveAccount,ctx:ResourceContext,reason:string,claim:unknown){
  const {actor,now,id}=ctx
  a.incidents.push({id:id+':'+a.incidents.length,at:now,actor:actor.id,controller:actor.controller,reason,
    claim,sourceSequence:a.sequence,resolution:null})
}

function cutoff(a:LiveAccount,ctx:{now:string}){
  const m=a.mandate
  if(a.cutoffs.some(c=>c.mandate===m.digest))return
  a.cutoffs.push({mandate:m.digest,custodian:m.custodian,controller:m.control,emergency:m.emergency,
    method:m.method,freezeRoute:m.freezeRoute,at:ctx.now,deadline:new Date(Date.parse(ctx.now)+m.hours*hour).toISOString()})
}

export function afterApply(state:Workspace,cmd:Command,ctx:{now:string}){
  if(!state.resources?.accounts.length)return
  const g=state.governance
  const people=actorsAt(g,ctx.now)
  for(const a of state.resources.accounts){
    const m=a.mandate
    if(!people.some(p=>p.id===m.custodian&&p.controller===m.control&&p.roles.includes('custodian'))||
       epoch(g,m.custodian,'custodian')!==m.epoch)cutoff(a,ctx)
  }
}

export function blocked(a:{cutoffs:{confirmed?:unknown,mandate:string}[],mandate:{digest:string}}){
  return a.cutoffs.some(c=>!c.confirmed||c.mandate===a.mandate.digest)
}

function transition(state:Workspace,cmd:Command,ctx:ResourceContext){
  const {actor,actors,id,hash,now}=ctx
  const time=Date.parse(now)
  const human=(role:string)=>actor.kind==='person'&&actor.roles.includes(role)
  const who=(id:string,role:string)=>actors.find(p=>p.id===id&&p.roles.includes(role))
  const s=state.resources
  const a=s.accounts.find(x=>x.id===cmd.accountId)
  const type=cmd.type.slice(9)
  check(type==='observe'||actor.kind==='person','Only enrolled members may act.')
  const proof={id,actor:actor.id,controller:actor.controller,at:now}
  if(type==='register'||type==='mandate'){
    check(human('owner'),'Only an owner can designate controls.')
    const {source,custodian:officer,emergency:alternate,second}=cmd
    check(typeof source==='string'&&typeof officer==='string'&&typeof alternate==='string'&&(!second||typeof second==='string'),'Select eligible officers and sources.')
    let draft:DraftAccount
    if(type==='register'){
      const name=text(cmd.name)
      check(!s.accounts.some(x=>x.name.toLowerCase()===name.toLowerCase()),'Account name already in use.')
      check(typeof cmd.unit==='string'&&['USD','seconds','byte-hours'].includes(cmd.unit),'Unsupported unit.')
      const end=typeof cmd.endsAt==='string'?Date.parse(cmd.endsAt):NaN
      check(time<end&&end<=time+366*24*hour,'Choose an end within one year.')
      draft={...account(id,name,cmd.unit,number(cmd.issued),source),
        endsAt:new Date(end).toISOString(),cutoffs:[],reports:[],history:[]}
    }else{
      check(a,'Select an account.')
      if(a.mandate.custodian!==officer||a.mandate.epoch!==epoch(state.governance,officer,'custodian'))cutoff(a,ctx)
      draft=a
    }
    const custodian=who(officer,'custodian')
    const emergency=who(alternate,'reconciler')
    const sources=second && typeof second==='string'?[source,second]:[source]
    const controllers=sources.map(p=>who(p,'oracle')?.controller)
    check(custodian?.kind==='person'&&emergency?.kind==='person'&&controllers.every((v):v is string=>Boolean(v)),'Select eligible officers and sources.')
    const parties=[actor.controller,custodian.controller,emergency.controller,...controllers]
    check(new Set(parties).size===parties.length,'Controls require separate controllers.')
    const mandate={...proof,accountId:draft.id,unit:draft.unit,sources,controllers,scope:text(cmd.scope),
      custodian:custodian.id,control:custodian.controller,emergency:emergency.id,
      epoch:epoch(state.governance,custodian.id,'custodian'),method:text(cmd.method),
      freezeRoute:text(cmd.freezeRoute),hours:number(cmd.hours,1,720),freshness:number(cmd.freshness,1,168),
      evidence:text(cmd.evidence),version:draft.history.length+1}
    const ready=Object.assign(draft,{mandate:{...mandate,digest:hash(mandate)},provider:source})
    ready.history.push(ready.mandate)
    if(type==='register')s.accounts.push(ready)
    return
  }
  check(a,'Select an account.')
  const m=a.mandate
  if(type==='renew'){
    check(human('owner')&&a.closed&&!blocked(a)&&!frozen(a),'Close and reconcile the current allocation first.')
    const limit=number(cmd.issued)
    const r=latest(a,now)
    check(r&&r.mandate===m.digest&&r.policy===ctx.policy&&r.sequence===a.sequence&&
      a.closedSequence!==undefined&&r.sequence>a.closedSequence&&!a.reports.some(p=>p.sequence>r.sequence&&p.mandate===m.digest)&&
      !m.controllers.includes(actor.controller),'New independent backing required after period close.')
    check(limit+a.held+Math.max(0,a.consumed-r.consumed)<=r.amount,'Insufficient backing after carryover.')
    const end=typeof cmd.endsAt==='string'?Date.parse(cmd.endsAt):NaN
    check(time<end&&end<=time+366*24*hour,'Choose an end within one year.')
    check(Number.isSafeInteger(a.issued+limit),'Allocation overflow.')
    a.period++
    a.endsAt=new Date(end).toISOString()
    a.issued+=limit
    a.available+=limit
    a.closed=false
    s.journal.push({...proof,period:a.period,unit:a.unit,accountId:a.id,operation:null,amount:limit,
      from:'issued',to:'available',why:'renew',reference:r.id,evidence:text(cmd.evidence)})
    return
  }
  if(type==='confirm'){
    const c=a.cutoffs.find(c=>c.mandate===cmd.digest&&!c.confirmed)
    check(c&&human('reconciler')&&![m.control,c.controller,m.controller].includes(actor.controller),'Independent review required.')
    check(c.mandate!==m.digest,'Appoint a replacement first.')
    check(time<Date.parse(c.deadline)||text(cmd.escalation),'Record the alternate freeze evidence.')
    c.confirmed={...proof,evidence:text(cmd.evidence),escalation:cmd.escalation??null}
    return
  }
  if(type==='observe'){
    check(m.sources.includes(actor.id)&&actor.roles.includes('oracle')&&m.controllers[m.sources.indexOf(actor.id)]===actor.controller,
      'Only a designated oracle may sign this statement.')
    const sequence=number(cmd.sequence)
    const record={...proof,amount:number(cmd.amount,0),sequence,upstream:text(cmd.upstream).toLowerCase(),
      evidence:text(cmd.evidence),mandate:m.digest,policy:ctx.policy,consumed:a.consumed}
    const old=a.reports.find(r=>r.mandate===m.digest&&r.actor===actor.id&&r.sequence===sequence)
    if(old){
      if(old.amount!==record.amount||old.upstream!==record.upstream||old.evidence!==record.evidence)
        incident(a,ctx,'Conflicting observation',record)
      return
    }
    check(sequence===a.sequence+1,'Sequence changed. Refresh and review.')
    a.reports.push(record)
    const reports=a.reports.filter(r=>r.sequence===sequence&&r.mandate===m.digest)
    if(reports.length<m.sources.length)return
    a.sequence=sequence
    if(new Set(reports.map(r=>r.upstream)).size!==reports.length||
       new Set(reports.map(r=>r.evidence)).size!==reports.length||
       reports.some(r=>r.amount!==record.amount||r.consumed!==record.consumed||r.policy!==record.policy)){
      incident(a,ctx,'Independent backing reports disagree or share a source',reports)
      return
    }
    a.observations.push({...record,reports,expires:new Date(Date.parse(reports[0].at)+hour*m.freshness).toISOString()})
    if(record.amount<a.held)incident(a,ctx,'Backing below outstanding commitments',record)
    return
  }
  const order=s.orders.find(o=>o.id===cmd.orderId&&o.accountId===a.id)
  const policy=hash([ctx.policy,m.digest,a.period])
  if(['request','approve','dispatch'].includes(type)){
    check(time<Date.parse(a.endsAt),'Allocation period ended.')
    check(!blocked(a),'Reconcile all external custody cutovers first.')
    check(who(m.custodian,'custodian')&&who(m.emergency,'reconciler'),'Refresh the custody mandate.')
    if(type!=='request'){
      check(order&&order.policy===policy,'Stale authority. Cancel the old commitment.')
      const r=latest(a,now)
      check(r&&r.policy===ctx.policy&&r.sequence===a.sequence&&!a.reports.some(item=>item.mandate===m.digest&&item.sequence>a.sequence),
        'Current independent statements required.')
      check(![order.controller,order.beneficiary].includes(m.control),'Conflicted custodian.')
    }
    if(type==='approve')check(actor.controller!==m.control,'Custodian cannot approve.')
  }
  if(type==='receipt'){
    check(order&&!m.controllers.includes(actor.controller)&&actor.controller!==m.control&&actor.controller!==order.controller,
      'Independent reconciliation required.')
  }
  if(type==='resolve')check(![m.control,m.controller,...m.controllers].includes(actor.controller),'Reconciler has a conflict.')
  const previous=a.incidents.length
  ledger(s,cmd,{...ctx,policy})
  const committed=s.accounts.find(b=>b.id===a.id)
  check(committed,'Select an account.')
  if(type==='close')committed.closedSequence=a.sequence
  for(const issue of committed.incidents.slice(previous))issue.controller=actor.controller
}

export function apply(state:Workspace,cmd:Command,ctx:Omit<ResourceContext,'actor'>&{actor?:Actor}){
  if(!cmd.type.startsWith('resource.'))return false
  check(ctx.actor,'Membership required.')
  const copy={...state,resources:structuredClone(state.resources)}
  if(!copy.resources)init(copy)
  afterApply(copy,cmd,ctx)
  transition(copy,cmd,{...ctx,actor:ctx.actor})
  state.resources=copy.resources
  return true
}
