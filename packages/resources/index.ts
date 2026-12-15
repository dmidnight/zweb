import type {Actor,Hash,Command} from '../types.ts'

export type ResourceContext = {
  actors:Actor[], actor:Actor, id:string, now:string, hash:Hash, policy?:string
}
type Stamp={id:string,actor:string,at:string}
type Control=Stamp & {controller:string}
export type Mandate=Control & {
  digest:string, accountId:string, unit:string, sources:string[], controllers:string[],
  scope:string, custodian:string, control:string, emergency:string, epoch:number, method:string,
  freezeRoute:string, hours:number, freshness:number, evidence:string, version:number
}
export type Report=Control & {
  amount:number, sequence:number, evidence:string, consumed:number,
  upstream?:string, mandate?:string, policy?:string
}
type Observation=Report & {expires:string,reports?:Report[]}
type Incident=Stamp & {
  reason:string,claim:unknown,controller?:string,sourceSequence?:number,
  resolution:null | (Stamp & {statement:string,evidence:string})
}
type Balance='available'|'held'|'consumed'|'retired'
export type Account=Record<Balance,number> & {
  id:string,name:string,unit:string,issued:number,provider:string|null,period:number,closed:boolean,
  observations:Observation[],sequence:number,incidents:Incident[],mandate?:Mandate,endsAt?:string
}
type Order=Control & {
  purpose:string,recipient:string,maximum:number,accountId:string,beneficiary:string,evidence:string,
  policy?:string,period?:number,unit?:string,scope?:string,deadline?:string,
  status:'requested'|'held'|'sent'|'cancelled'|'settled',digest:string,held:number,
  approval:null|(Control & {request:string,policy:string|null,statement:string,digest:string}),
  dispatch:null|(Control & {operation:string})
}
type Receipt=Stamp & {
  accountId:string,orderId:string,reference:string,amount:number,fee:number,
  kind:'partial'|'final'|'refund',fill:string|null,evidence:string,digest:string,
  status:'pending'|'disputed'|'posted',refunded:number
}
type Posting=Stamp & {
  period:number, unit:string,accountId:string,operation:string|null,amount:number,
  from:Balance|'issued',to:Balance,why:string,reference:string|null,evidence?:string
}
export type ResourceState<T extends Account=Account>={
  accounts:T[], orders:Order[], journal:Posting[], receipts:Receipt[]
}

// Local profile. The host seals the actor and the command. Custody, observations
// and provider receipts are simulated. No connector initiates real transfers.
function check(test:unknown, reason:string):asserts test {
  if (!test) throw new Error(reason)
}
function text(value:unknown, label='Evidence') {
  check(typeof value === 'string' && value.trim() && value.length<=500,label+' required (maximum 500 characters).')
  return value.trim()
}
function qty(value:unknown,min=1) {
  check(typeof value==='number'&&Number.isSafeInteger(value)&&value>=min&&value<=1e12,'Invalid quantity.')
  return value
}
export function account(id:string,name:string,unit:string,issued:number,provider:string|null):Account {
  return {id,name,unit,issued,available:issued,held:0,consumed:0,retired:0,provider,
    period:1,closed:false,observations:[],sequence:0,incidents:[]}
}
export function initial(actors:Actor[]=[]):ResourceState {
  const source = (role:string)=>actors.find(a=>a.kind==='system'&&a.roles.includes(role))?.id??null
  return {
    accounts:[
      account('treasury','Operating funds','USD',2500000,source('controller')),
      account('compute','Compute pool','seconds',360000,source('runner'))
    ],orders:[],journal:[],receipts:[]
  }
}
export function latest<T extends {at:string,expires:string}>(a:{observations:T[]},now:string):T|null {
  const observation=a.observations.at(-1)
  return observation&&Date.parse(observation.at)<=Date.parse(now)&&Date.parse(observation.expires)>Date.parse(now)?observation:null
}
export function frozen(a:{incidents:{resolution:unknown}[]}) { return a.incidents.some(i=>!i.resolution) }

function applyTo(state:ResourceState,cmd:Command,ctx:ResourceContext) {
  const {actor,actors,id,now,hash}=ctx
  const time=Date.parse(now)
  check(Number.isFinite(time)&&actor.controller,'Missing clock or controller.')
  const has=(role:string)=>actor.kind==='person'&&actor.roles.includes(role)
  const controller=(who:string)=>actors.find(p=>p.id===who)?.controller
  const stamp={actor:actor.id,at:now,id}
  const selected=state.accounts.find(item=>item.id===cmd.accountId)
  check(selected,'Choose an account.')
  const a=selected
  const order=state.orders.find(r=>r.id===cmd.orderId&&r.accountId===a.id)
  const canFund=()=>check(!a.closed&&!frozen(a),'The account is closed or under review.')
  function checkSource() {
    const r=latest(a,now)
    check(r,'Record a current provider statement first.')
    if(a.mandate) {
      check(r.mandate===a.mandate.digest && r.reports?.every(report=>report.controller!==actor.controller && actors.some(p=>p.id===report.actor&&p.controller===report.controller&&p.roles.includes('oracle'))),'The approved sources must remain independent and enrolled.')
      return r
    }
    check(controller(r.actor)===r.controller&&r.actor===a.provider&&
      actors.some(p=>p.id===r.actor&&p.kind==='system'&&p.roles.includes(a.id==='treasury'?'controller':'runner')),
      'Approved provider unavailable.')
    check(r.controller!==actor.controller,'The provider cannot authorize this operation.')
    return r
  }
  function incident(reason:string,claim:unknown) {
    a.incidents.push({...stamp,id:id+':'+a.incidents.length,reason,claim,resolution:null})
  }
  function post(from:Balance,to:Balance,amount:number,why:string,reference:string|null=null) {
    if (!amount) return
    check(amount>0&&a[from]>=amount,'Insufficient '+from+' capacity.')
    a[from]-=amount
    a[to]+=amount
    state.journal.push({...stamp,period:why==='close'?a.period:(order?.period??a.period),unit:a.unit,accountId:a.id,operation:order?.id??null,
      amount,from,to,why,reference})
  }
  if (cmd.type==='resource.observe') {
    check(actor.id===a.provider&&actor.kind==='system'&&actor.roles.includes(a.id==='treasury'?'controller':'runner'),'Use the designated provider.')
    const record={amount:qty(cmd.amount,0),evidence:text(cmd.evidence),sequence:qty(cmd.sequence)}
    const current=a.observations.at(-1)
    if(current&&current.sequence===record.sequence) {
      if(record.amount!==current.amount||current.evidence!==record.evidence) incident('Conflicting observation',record)
      return
    }
    check(record.sequence===a.sequence+1,'Statement sequence changed.')
    a.observations.push({...stamp,...record,controller:actor.controller,
      expires:new Date(time+86400000).toISOString(),consumed:a.consumed})
    a.sequence=record.sequence
    if(record.amount<a.held) incident('Reported balance is below outstanding holds',record)
    return
  }
  if (cmd.type==='resource.resolve') {
    check(has('reconciler'),'An independent reconciler is required.')
    const issue=a.incidents.find(i=>i.id===cmd.incidentId&&!i.resolution)
    check(issue&&(issue.controller??controller(issue.actor))&&(issue.controller??controller(issue.actor))!==actor.controller,'Use another independent reconciler.')
    const r=checkSource()
    check(r.at>=issue.at&&r.amount>=a.held&&issue.sourceSequence!==undefined&&r.sequence>issue.sourceSequence,'Record a newer statement covering all holds.')
    issue.resolution={...stamp,statement:r.id,evidence:text(cmd.evidence)}
    return
  }
  if (cmd.type==='resource.close') {
    check(has('owner')&&!a.closed&&!frozen(a),'An owner must close an open account.')
    post('available','retired',a.available,'close')
    a.closed=true
    return
  }
  if(cmd.type==='resource.request') {
    canFund()
    check(has('buyer'),'A buyer must request the allocation.')
    const recipient=actors.find(p=>p.id===cmd.recipient)
    check(recipient?.controller,'Choose an enrolled recipient.')
    const maximum=qty(cmd.maximum)
    check(maximum<=a.available,'Maximum exceeds the available allocation.')
    const request={...stamp,purpose:text(cmd.purpose,'Purpose'),recipient:recipient.id,maximum,accountId:a.id,
      controller:actor.controller,beneficiary:recipient.controller,evidence:text(cmd.evidence)}
    if(a.mandate)Object.assign(request,{policy:ctx.policy,period:a.period,unit:a.unit,scope:a.mandate.scope,deadline:a.endsAt})
    state.orders.unshift({...request,status:'requested',digest:hash(request),held:0,approval:null,dispatch:null})
    return
  }
  check(order,'Unknown request.')
  if(cmd.type==='resource.cancel') {
    check((has('buyer')&&order.actor===actor.id)||has('director'),'A director or the requesting buyer can cancel.')
    check(['requested','held'].includes(order.status),'A dispatched request requires reconciliation.')
    post('held',a.closed||order.period&&order.period!==a.period?'retired':'available',order.held,'cancel')
    order.held=0
    order.status='cancelled'
    return
  }
  if (cmd.type==='resource.approve') {
    canFund()
    check(order.status==='requested'&&cmd.digest===order.digest,'Request changed.')
    check(has('director')&&![order.controller,order.beneficiary].includes(actor.controller),
      'An independent director must approve.')
    const r=checkSource()
    check((r.reports??[r]).every(report=>![order.controller,order.beneficiary].includes(report.controller)),'The provider must be independent of buyer and recipient.')
    check(order.maximum+a.held+Math.max(0,a.consumed-r.consumed)<=r.amount,'Insufficient verified backing.')
    const approval={...stamp,request:order.digest,policy:ctx.policy??null,controller:actor.controller,statement:r.id}
    order.approval={...approval,digest:hash(approval)}
    post('available','held',order.maximum,'reserve',r.id)
    order.held=order.maximum
    order.status='held'
    return
  }
  if(cmd.type==='resource.dispatch') {
    canFund()
    check(order.status==='held'&&order.approval&&cmd.digest===order.approval.digest,'No matching approval.')
    const r=checkSource()
    const approval=order.approval
    const approves=actors.find(p=>p.id===approval.actor)
    const buyer=actors.find(p=>p.id===order.actor)
    check(approves?.roles.includes('director')&&approves.controller===order.approval.controller&&
      buyer?.roles.includes('buyer')&&buyer.controller===order.controller&&
      controller(order.recipient)===order.beneficiary&&r.id===order.approval.statement&&
      (ctx.policy??null)===order.approval.policy,
      'Authority or statement changed. Cancel the hold and submit a new request.')
    check((a.mandate?has('custodian')&&actor.id===a.mandate.custodian:has('owner'))&&![order.controller,order.beneficiary,order.approval.controller].includes(actor.controller),
      'An independent authorized custodian must dispatch.')
    order.status='sent'
    order.dispatch={...stamp,controller:actor.controller,operation:hash({order:order.id,digest:cmd.digest})}
    return
  }
  if(cmd.type==='resource.receipt') {
    check(order.dispatch&&has('reconciler')&&![order.dispatch.controller,order.beneficiary].includes(actor.controller),
      'An independent reconciler must record a provider receipt.')
    const kind=cmd.kind
    check(kind==='partial'||kind==='final'||kind==='refund','Unknown receipt type.')
    const receipt:Omit<Receipt,keyof Stamp|'status'|'digest'|'refunded'>={accountId:a.id,orderId:order.id,reference:text(cmd.reference,'Receipt ID'),amount:qty(cmd.amount,0),
      fee:qty(cmd.fee??0,0),kind,fill:cmd.kind==='refund'?text(cmd.fill,'Original receipt'):null,evidence:text(cmd.evidence)}
    const existing=state.receipts.find(e=>e.accountId===a.id&&e.reference===receipt.reference)
    const digest=hash(receipt)
    if(existing) {
      if(existing.digest!==digest) incident('Conflicting provider receipt',receipt)
      return
    }
    const record:Receipt={...stamp,...receipt,digest,status:'pending',refunded:0}
    state.receipts.push(record)
    function dispute(row:Receipt,why:string) {
      row.status='disputed'
      incident(why,{reference:row.reference,digest:row.digest})
    }
    function refund(row:Receipt) {
      const fill=state.receipts.find(f=>f.orderId===receipt.orderId&&f.reference===row.fill)
      if(!fill) return
      if(fill.kind==='refund'||fill.status!=='posted'||row.amount>fill.amount-fill.refunded)
        return dispute(row,'Refund exceeds the original fill')
      post('consumed','retired',row.amount,'refund',row.reference)
      row.status='posted'
      fill.refunded+=row.amount
    }
    if(cmd.kind==='refund') {
      check(record.amount>0&&!record.fee&&text(record.fill,'Original receipt')!==record.reference,'Invalid refund.')
      return refund(record)
    }
    const total=receipt.amount+receipt.fee
    if(order.status!=='sent'||total>order.held) return dispute(record,'Unexpected settlement')
    post('held','consumed',total,'settle',receipt.reference)
    order.held-=total
    record.status='posted'
    if(cmd.kind==='final') {
      post('held',a.closed||order.period&&order.period!==a.period?'retired':'available',order.held,'release',receipt.reference)
      order.status='settled'
      order.held=0
    }
    for(const item of state.receipts.filter(r=>r.orderId===order.id&&r.status==='pending'&&r.fill===receipt.reference))
      refund(item)
    return
  }
  throw new Error('Unknown resource operation.')
}

// Reject the complete proposal on any failed precondition.
export function apply(state:ResourceState,cmd:Command,ctx:ResourceContext) {
  const next=structuredClone(state)
  applyTo(next,cmd,ctx)
  for(const a of next.accounts) {
    for(const issue of a.incidents) issue.sourceSequence??=a.sequence
    check(a.issued===a.available+a.held+a.consumed+a.retired,'Unbalanced allocation.')
    const commitments=next.orders.filter(i=>i.accountId===a.id).reduce((sum,r)=>sum+r.held,0)
    check(a.held===commitments,'Unbalanced holds.')
  }
  Object.assign(state,next)
}
