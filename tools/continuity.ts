// Specification oracle for one synthetic charter. The caller supplies the
// trusted directory, effective roster snapshot, clock and complete case log.
// Signed, flat test messages are not the production JWS wire profile.
import { verify, type KeyObject } from 'node:crypto'

type Rule = {body:string; quorum:number[]; approval:number[]; minControllers:number}
export type Charter = {
  founders:string[]; publisher:string; constitution:string; procedure:string
  bodies:Record<string,Record<string,number>>; rules:Record<string,Rule[]>
  vacancy:{normal:string;fallback:string;fallbackPower:string;fallbackThreshold:Rule;certifiers:string[]}
  coverage:{stewards:string[];routes:string[];monitor:string;responseWindow:number;
    maxTerm:number;appointingOfficer:string;registries:string[];qualifier:string}
}
export type Context = {
  k:Charter; keys:Record<string,KeyObject>; controllers:Record<string,string|undefined>
  now:number; roster:number; availableBoard?:number; authorized?:boolean; verified?:boolean
}
type Message = {
  subject:string; actor:string; at:number; type:string; body?:string; choice?:string
  seat?:string; cause?:string; start?:number; expires?:number; origin?:string
}
export type Signed = {message:Message; signature:Buffer}
type Proposal = {parent:string;procedure:string;roster:number;author:string;open:number;
  expires:number;action:string;candidate?:string}
type Seat = {holder:string|null;duty:string;epoch:number;substantive?:string;until?:number}
type Order = Seat & {reason:string;next:string|null;roster:number;open:number;expires:number;until:number}

export function bytes(message:object) {
  return Buffer.from(JSON.stringify(Object.entries(message).sort(([a],[b]) => a<b ? -1 : a>b ? 1 : 0)))
}

function evidence(ctx:Context, subject:string, records:Signed[]) {
  const {keys,controllers,now} = ctx
  if (!subject || !Number.isSafeInteger(now)) return []
  return records.filter(({message,signature}) => {
    const {actor,at} = message
    return message.subject===subject && Number.isSafeInteger(at) && at<=now &&
      Object.hasOwn(keys,actor) && Object.hasOwn(controllers,actor) && controllers[actor] &&
      verify('sha256',bytes(message),keys[actor],signature)
  }).map(r=>r.message)
}

export function formation(ctx:Context, packet:string, records:Signed[]) {
  const signed=evidence(ctx,packet,records)
  return ctx.k.founders.every(actor =>
    signed.some(e=>e.actor===actor && e.type==='consent' && ctx.now<(e.expires??NaN)) &&
    !signed.some(e=>e.actor===actor && e.type==='withdraw'))
}

function passes(ctx:Context,rule:Rule,log:Message[]) {
  const weights=ctx.k.bodies[rule.body]
  const total=Object.values(weights).reduce((a,b)=>a+BigInt(b),0n)
  const voters=new Set(), controllers=new Set()
  let cast=0n, yes=0n, no=0n
  for (const e of log) {
    if (e.type!=='vote' || e.body!==rule.body) continue
    if (voters.has(e.actor) || !Object.hasOwn(weights,e.actor) ||
        !['yes','no','abstain'].includes(e.choice??'')) return false
    voters.add(e.actor)
    const weight=BigInt(weights[e.actor])
    cast+=weight
    if(e.choice==='yes') {
      yes+=weight
      controllers.add(ctx.controllers[e.actor])
    }
    if(e.choice==='no') no+=weight
  }
  const meets=(n:bigint,[a,b]:number[])=>total>0n && n*BigInt(b)>=total*BigInt(a)
  return yes>no && meets(cast,rule.quorum) && meets(yes,rule.approval)
    && controllers.size>=rule.minControllers
}

// Bind the entire flat proposal, including the roster, term and amendment.
export const bind = (proposal:object) => bytes(proposal).toString('base64url')

export function collective(ctx:Context,p:Proposal,records:Signed[]) {
  const {k,roster,now,controllers}=ctx
  if (p.parent!==k.constitution || p.procedure!==k.procedure ||
      p.roster!==roster || !(p.open<=now && now<p.expires)) return false
  const log=evidence(ctx,bind(p),records).filter(e=>e.at>=p.open)
  if (log.some(e=>e.type==='challenge')) return false
  if (p.action===k.vacancy.fallbackPower) {
    // Fixed seats in the test charter. Two independent offices attest to
    // each structural vacancy. Silence or a boycott cannot reduce the count.
    const seats=Object.keys(k.bodies[k.vacancy.normal])
    const electors=Object.keys(k.bodies[k.vacancy.fallback])
    const interested=new Set([...seats,...electors].map(id=>controllers[id]))
    const vacant=seats.filter(seat=>{
      const end=log.find(e=>e.type==='term-end' && e.seat===seat && e.actor==='registrar')
      if(!end) return false
      const certificates=log.filter(e=>e.type==='vacancy' && e.seat===seat &&
        e.at>=end.at && now<(e.expires??NaN) && !interested.has(controllers[e.actor]) &&
        k.vacancy.certifiers.includes(e.actor) && e.cause==='term-ended')
      return new Set(certificates.map(e=>controllers[e.actor])).size>=2
    })
    return seats.length-vacant.length<k.rules.replaceExecutive[0].minControllers &&
      passes(ctx,k.vacancy.fallbackThreshold,log)
  }
  if (!Object.hasOwn(k.rules,p.action)) return false
  if (p.action==='amend' && (!controllers[p.author] || !log.some(e=>
    e.type==='publish' && e.actor===k.publisher &&
    controllers[e.actor]!==controllers[p.author]))) return false
  return k.rules[p.action].every(rule=>passes(ctx,rule,log))
}

// Positions in this fixture use integer ticks and half-open intervals.
// Only ticks covered by a monitor receipt count. Explicit outage wins.
// A gap in coverage counts as unknown. An outage never extends an acting term.
function healthyTicks(log:Message[],from:number,to:number,monitor:string) {
  const intervals=log.filter((e):e is Message & {start:number}=>e.actor===monitor && ['healthy','outage'].includes(e.type)
    && e.start!==undefined && Number.isSafeInteger(e.start) && e.start<e.at)
  const points=[...new Set([from,to,...intervals.flatMap(e=>[e.start,e.at])])]
    .filter(t=>from<=t && t<=to).sort((a,b)=>a-b)
  let ticks=0
  for(let i=1;i<points.length;i++) {
    const segment=intervals.filter(e=>e.start<=points[i-1] && e.at>=points[i])
    if(segment.length && segment.every(e=>e.type==='healthy')) ticks+=points[i]-points[i-1]
  }
  return ticks
}

export function handover(ctx:Context,seat:Seat,order:Order,records:Signed[]):Seat {
  const {now,k,controllers}=ctx
  const {duty,epoch,holder}=seat
  const {stewards,routes,monitor,responseWindow,maxTerm,appointingOfficer,registries}=k.coverage
  if(order.duty!==duty || order.epoch!==epoch || order.holder!==holder ||
     order.roster!==ctx.roster || !holder || !controllers[holder] ||
     !(order.open<=now && now<order.expires)) return seat
  const log=evidence(ctx,bind(order),records).filter(e=>e.at>=order.open)
  if (log.some(e=>e.type==='challenge')) return seat
  const has=(type:string,actor:string)=>log.some(e=>e.type===type && e.actor===actor)
  const excluded=new Set([controllers[holder],order.next===null?undefined:controllers[order.next]])
  const distinct=(events:Message[])=>new Set(events.map(e=>controllers[e.actor])).size
  const officer=has('appoint',appointingOfficer) && !excluded.has(controllers[appointingOfficer])
  if(order.reason==='confirmed-death') {
    const reports=log.filter(e=>e.type==='death' && registries.includes(e.actor) &&
      !excluded.has(controllers[e.actor]) && e.origin)
    if(!officer || distinct(reports)<2 || new Set(reports.map(e=>e.origin)).size<2 ||
       order.next!==null) return seat
    return {duty,epoch:epoch+1,holder:null}
  }
  if (!officer || !order.next || !controllers[order.next] || order.next===holder ||
      !has('accept',order.next) || !log.some(e=>e.type==='qualified' &&
        e.actor===k.coverage.qualifier && now<(e.expires??NaN))) return seat
  const next={duty,epoch:epoch+1,holder:order.next}
  if(order.reason==='return' && seat.substantive===order.next) return next
  if(order.reason!=='acting' || seat.substantive || has('respond',holder) ||
     log.some(e=>e.actor===k.coverage.qualifier && e.type==='approved-leave') ||
     !(now<order.until && order.until<=now+maxTerm)) return seat
  const delivered=routes.map(route=>log.find(e=>e.actor===route && e.type==='delivered')).filter((e):e is Message=>!!e)
  if(delivered.length!==routes.length || distinct(delivered)!==routes.length) return seat
  const start=Math.max(...delivered.map(e=>e.at))
  const findings=log.filter(e=>e.type==='unavailable' && stewards.includes(e.actor) &&
    !excluded.has(controllers[e.actor]) && e.origin && e.at>=start && now<(e.expires??NaN) &&
    log.some(order=>order.type==='appoint' && order.actor===appointingOfficer && order.at>=e.at) &&
    healthyTicks(log,start,e.at,monitor)>=responseWindow)
  if(!findings.some(a=>findings.some(b=>controllers[a.actor]!==controllers[b.actor] &&
     a.origin!==b.origin))) return seat
  return {...next,substantive:holder,until:order.until}
}

export function mayAct(seat:Seat,grant:Seat,now:number) {
  return !!seat.holder && grant.holder===seat.holder && grant.epoch===seat.epoch &&
    grant.duty===seat.duty && (seat.until===undefined || now<seat.until)
}
