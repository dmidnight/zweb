import type {Actor,Context,Governance,Command,Assignment,Ballot,Totals,Charter,Options,Proposal,Inquiry} from './types.ts'
import {recovery,recoveryPlan,qualified,restore,boardSeats} from './recovery.ts'
export {qualified,recoveryPlan}
// Deterministic local profile. The journal binds each command to its simulated
// actor and time. A click in this profile is not a real-world identity proof.
const hour = 3600000
const controls = new Set(['owner','member','executive','board','director','publisher','registrar','steward'])
const base = {
  mission: 'Coordinate people and agents around measurable goals with accountable, evidence-backed decisions.',
  threshold: 66, quorum: 66, minControllers: 2, noticeHours: 24, actingHours: 168
}
function check(condition:unknown,message:string):asserts condition {
  if (!condition) throw new Error(message)
}
function text(value:unknown,name:string,max:number = 160) {
  check(typeof value === 'string' && value.trim().length >= 3 && value.trim().length <= max,
    name+' must contain 3–'+max+' characters.')
  return value.trim()
}
function number(value:unknown,name:string,min:number,max:number) {
  check(typeof value==='number'&&Number.isInteger(value) && value >= min && value <= max,
    name+' must be an integer between '+min+' and '+max+'.')
  return value
}
function charter(input:Charter | undefined,seats:number) {
  check(input && Object.keys(input).every(key=>Object.hasOwn(base,key)), 'Unknown charter field.')
  return {
    mission: text(input.mission,'Mission',500),
    quorum: number(input.quorum,'Quorum',51,100),
    threshold: number(input.threshold,'Approval threshold',51,100),
    minControllers: number(input.minControllers,'Independent controllers',2,seats),
    noticeHours: number(input.noticeHours,'Notice hours',1,336),
    actingHours: number(input.actingHours,'Acting hours',1,720)
  }
}
function person(g:Governance,id:string) {
  const actor = g.actors.find(a=>a.id===id)
  check(actor?.kind==='person' && actor.controller, 'A human with an enrolled controller is required.')
  return actor
}
const has = (actor:Actor, role:string) => actor.roles.includes(role)
const board = (g:Pick<Governance,'actors'>) => g.actors.filter(a=>a.kind==='person' && has(a,'board'))
const controllers = (g:Governance, ids:string[]) => new Set(ids.map(id=>person(g,id).controller))
const same = (a:Actor,b:Actor) => a.controller === b.controller
const event = (actor:Actor, at:string) => ({actor:actor.id,at})
const atPlus = (iso:string,hours:number) => new Date(Date.parse(iso)+hours*hour).toISOString()
const epochKey = (actor:string,role:string) => JSON.stringify([actor,role])
export const epoch = (g:Pick<Governance,'epochs'>,actor:string,role:string) => g.epochs[epochKey(actor,role)] ?? 0
function formation(g:Omit<Governance,'formation'>,hash:Context["hash"]|undefined,nonce:string) {
  const founders=board(g).map(a=>a.id).sort()
  const packet:Record<string,unknown>={profile:'local-formation/1',name:g.name,charter:g.charter,founders,nonce,
    roster:g.actors.map(({id,roles,kind,controller})=>({id,roles,kind,controller}))}
  if(g.collective) packet.collective=structuredClone(g.collective)
  return {founders,packet,consents:[],digest:hash ? hash(packet) : null}
}

export function initial(actors:Actor[],options:Options={}) {
  const formed = options.formed ?? true
  const g:Governance = {
    actors:structuredClone(actors),name:options.name ?? 'Civic Works',formed,
    charter:{...base},version:formed ? 1 : 0,proposals:[],inquiries:[],history:[],
    epochs:{},roster:0,cutovers:[],formation:{packet:null,founders:[],consents:[],digest:null}
  }
  // Prior local workspaces have no auxiliary membership seats and retain
  // their original founding packet and single-body constitutional rules.
  if(['alex','pat','eli','june'].every(id=>actors.some(a=>a.id===id))) {
    const seats=(ids:string[])=>ids.map((actor,i)=>({actor,weight:i===0?2:1}))
    g.collective={version:1,delayHours:24,board:seats(board(g).map(a=>a.id)),
      executives:seats(['eli','june'])}
    for(const {actor} of g.collective.executives) {
      const holder=person(g,actor)
      if(!has(holder,'executive')) holder.roles.push('executive')
    }
  }
  g.formation=formation(g,options.hash, options.nonce ?? 'initial')
  if (formed) {
    g.history.push({version:1,actor:'system',at:options.now ?? '1970-01-01T00:00:00.000Z',
      charter:{...base},digest:g.formation.digest,seeded:true})
  }
  return g
}

// A deputy loses the affected duty at expiry even without a timer event.
// The incumbent only regains access through an explicit restoration decision.
export function actorsAt<T extends {id:string;roles:string[]}>(g:{
  actors:T[]; inquiries:{status:string;to:string;role:string;coveredAt?:string;until?:string|null}[]
},now:string):T[] {
  const time=Date.parse(now)
  return g.actors.map(actor=>({...actor,roles:actor.roles.filter(role=>
    !g.inquiries.some(i=>i.status==='covered' && i.to===actor.id && i.role===role &&
      !(i.coveredAt && i.until && Date.parse(i.coveredAt)<=time && time<Date.parse(i.until))))}))
}

function found(g:Governance,cmd:Command,ctx:Context,actor:Actor) {
  const f=g.formation
  check(f.founders.includes(actor.id),'Only a founding director can ratify the packet.')
  if (cmd.type==='gov.found') {
    const name=text(cmd.name??g.name,'Organization name')
    const next=charter(cmd.charter??g.charter,g.collective?.executives.length??f.founders.length)
    const replacement=formation({...g,name,charter:next},ctx.hash,ctx.id)
    Object.assign(g,{name,charter:next,formation:replacement})
    return
  }
  check(f.digest && cmd.digest===f.digest,'Review the latest founding packet before signing.')
  const signed=f.consents.some(c=>c.actor===actor.id)
  if (cmd.type==='gov.consent') {
    check(!signed,'This founder has already signed.')
    f.consents.push({...event(actor,ctx.now),digest:f.digest})
  } else if (cmd.type==='gov.withdraw') {
    check(signed,'There is no active consent to withdraw.')
    // A withdrawn agreement cannot be reactivated using old signatures.
    g.formation=formation(g,ctx.hash,ctx.id)
  } else if (cmd.type==='gov.constitute') {
    check(f.founders.length>=g.charter.minControllers && controllers(g,f.founders).size>=g.charter.minControllers,
      'Founders lack independent control.')
    check(f.founders.every(id=>f.consents.some(c=>c.actor===id && c.digest===f.digest)),
      'All founders must sign this exact packet.')
    check(g.actors.some(a=>a.kind==='person' && has(a,'publisher')),'No human publisher is enrolled.')
    g.formed=true
    g.version=1
    g.history.push({version:1,charter:{...g.charter},digest:f.digest,...event(actor,ctx.now)})
  } else throw new Error('Ratify the founding packet first.')
}

function pair(g:Governance,cmd:Partial<Assignment>):Assignment {
  check(cmd.from && cmd.to && cmd.role,'Choose a duty and both participants.')
  const source=person(g,cmd.from), recipient=person(g,cmd.to)
  if(g.joint){
    check(!['owner','director','steward','registrar','member'].includes(cmd.role),'Transfer linked duties through their primary office.')
    if(['publisher','board'].includes(cmd.role))check(qualified(g,recipient.id),'Choose a member outside protected offices.')
    if(cmd.role==='board'&&boardSeats(g).some(s=>s.actor===source.id&&s.vacant)){
      check(!recoveryPlan(g).needed,'Only the preauthorized quorum route can restore vacant seats.')
      return {from:cmd.from,to:cmd.to,role:'board',vacant:true}
    }
  }
  if(g.collective) {
    check(cmd.role!=='executive','Replace executive seats through a slate decision.')
    if(['board','publisher'].includes(cmd.role)) {
      check(!g.actors.some(a=>same(a,recipient) && has(a,'executive')),'Executives cannot hold an oversight or publication seat.')
      if(cmd.role==='publisher') check(!has(recipient,'board'),'The publisher must be outside the board.')
      if(cmd.role==='board') check(!has(recipient,'publisher'),'The publisher must be outside the board.')
    }
  }
  check(!same(source,recipient),'Choose two independently controlled people.')
  check(has(source,cmd.role) && !has(recipient,cmd.role),'This duty is unavailable for transfer.')
  if (cmd.role==='director' || cmd.role==='publisher') {
    const other=cmd.role==='director'?'publisher':'director'
    check(!g.actors.some(a=>has(a,other) && same(a,recipient)),
      'The director and publisher must remain independently controlled.')
  }
  check(!g.inquiries.some(i=>i.status==='covered' && i.role===cmd.role &&
    [cmd.from,cmd.to].some(id=>i.from===id || i.to===id)),'Resolve acting coverage first.')
  return {from:cmd.from,to:cmd.to,role:cmd.role}
}
function independent(g:Governance,actor:Actor,item:object & Partial<Assignment>) {
  return ![item.from,item.to].some(id=>id && same(actor,person(g,id)))
}
function propose(g:Governance,cmd:Command,ctx:Context,actor:Actor,id:string) {
  if(g.joint)check(!recoveryPlan(g).needed,'Ordinary authority frozen until quorum is restored.')
  if(cmd.kind==='paired'||cmd.kind==='slate') return proposeCollective(g,cmd,ctx,actor,id)
  check(!(g.collective && cmd.kind==='amend'),'Amend the charter and change procedure together.')
  check(cmd.kind==='amend'||cmd.kind==='transfer','Choose amendment or transfer.')
  const change=cmd.kind==='amend' ? {charter:charter(cmd.charter,controllers(g,board(g).map(a=>a.id)).size)} : pair(g,cmd)
  const eligible=board(g).filter(a=>independent(g,a,change)).map(a=>a.id).sort()
  check(controllers(g,eligible).size>=g.charter.minControllers,'Insufficient independent directors after recusals.')
  const packet={id,kind:cmd.kind,title:text(cmd.title,'Title'),version:g.version,author:actor.id,at:ctx.now,
    eligible,rules:{...g.charter},...change}
  g.proposals.unshift({...packet,digest:ctx.hash(packet),votes:[],accepted:false,status:'open'})
}

export function tally(g:Pick<Governance,'actors'>,p:Ballot) {
  if(p.chambers) return collectiveTally(p)
  const count=(choice:string)=>p.votes.filter(v=>v.choice===choice).length
  const yes=count('yes'),no=count('no'),abstain=count('abstain')
  const distinct=new Set(p.votes.filter(v=>v.choice==='yes').map(v=>g.actors.find(a=>a.id===v.actor)?.controller??v.actor)).size
  const needed=Math.ceil(p.rules.threshold*p.eligible.length/100)
  const quorum=Math.ceil(p.rules.quorum*p.eligible.length/100)
  return {yes,no,abstain,distinct,needed,quorum,passed:yes>=needed && yes>no &&
    yes+no+abstain>=quorum && distinct>=p.rules.minControllers}
}

function cutover(g:Governance,item:Partial<Assignment> & {id:string},actor:Actor,now:string,mode:string) {
  check(item.from&&item.to&&item.role,"Missing appointment.")
  const reverse=mode==='restore'
  const from=person(g,reverse?item.to:item.from)
  const to=person(g,reverse?item.from:item.to)
  const role=item.role
  if(g.joint&&item.vacant)return restore(g,item.from,item.to,'elected',item.id,actor,now)
  if(g.joint&&['board','publisher'].includes(role)){
    for(const linked of (role==='board'?['owner','steward','director']:['registrar'])){
      if(!has(from,linked))continue
      from.roles=from.roles.filter(r=>r!==linked)
      to.roles.push(linked)
      for (const a of [from,to])g.epochs[epochKey(a.id,linked)]=epoch(g,a.id,linked)+1
    }
  }
  check(has(from,role) && !has(to,role),'The appointment has changed.')
  from.roles=from.roles.filter(r=>r!==role)
  to.roles=[...to.roles,role]
  for (const a of [from,to]) g.epochs[epochKey(a.id,role)] = epoch(g,a.id,role)+1
  g.roster++
  if(g.joint && !g.collective && role==='board'){
    const seat=boardSeats(g).find(s=>s.actor===from.id)
    check(seat,'Missing appointment seat.')
    seat.actor=to.id
  }
  if(g.collective && ['board','executive'].includes(role)) {
    const body=role==='board'?'board':'executives'
    const seat=g.collective[body].find(s=>s.actor===from.id)
    check(seat,'Missing appointment seat.')
    seat.actor=to.id
  }
  g.cutovers.push({id:item.id,mode,role,from:from.id,to:to.id,roster:g.roster,...event(actor,now)})
  for (const other of [...g.proposals,...g.inquiries]) {
    if(other===item || !['open','challenged'].includes(other.status)) continue
    if(role==='board' || (other.chambers && ['executive','publisher'].includes(role)) || (other.role===role &&
      [from.id,to.id].some(id=>[other.from,other.to].includes(id)))) other.status='stale'
  }
}
function decide(g:Governance,p:Proposal,cmd:Command,ctx:Context,actor:Actor) {
  check(p.status==='open' && p.version===g.version,'Proposal is no longer open.')
  check(cmd.digest===p.digest,'Review the current proposal digest.')
  if(p.chambers) return decideCollective(g,p,cmd,ctx,actor)
  if(cmd.type==='gov.vote') {
    check(has(actor,'board') && p.eligible.includes(actor.id),'This actor cannot vote on this proposal.')
    check(cmd.choice&&['yes','no','abstain'].includes(cmd.choice),'Unknown ballot choice.')
    check(!p.votes.some(v=>v.actor===actor.id),'Only one ballot per eligible office.')
    p.votes.push({...event(actor,ctx.now),choice:cmd.choice,digest:p.digest})
    if(p.votes.length===p.eligible.length && !tally(g,p).passed) p.status='rejected'
    return
  }
  check(cmd.type==='gov.activate','Unknown proposal action.')
  // Replacing the sole publisher must never depend on their cooperation.
  const authority=p.role==='publisher'?'director':'publisher'
  check(has(actor,authority) && !same(actor,person(g,p.author)) && independent(g,actor,p),
    'An independent '+authority+' must authorize activation.')
  check(tally(g,p).passed,'The current charter requires more qualifying votes.')
  if(p.kind==='amend') {
    g.version++
    check(p.charter,'Missing charter.')
    g.charter={...p.charter}
    g.history.push({version:g.version,charter:{...g.charter},digest:p.digest,...event(actor,ctx.now)})
    for(const item of [...g.proposals,...g.inquiries]) if(['open','challenged'].includes(item.status)) item.status='stale'
  } else {
    check(p.accepted,'The incoming holder must accept the appointment.')
    pair(g,p)
    cutover(g,p,actor,ctx.now,'transfer')
  }
  p.status='activated'
  p.activation=event(actor,ctx.now)
}

function inquire(g:Governance,cmd:Command,ctx:Context,actor:Actor,id:string) {
  const change=pair(g,cmd)
  check(!controls.has(change.role),'Control offices require a board decision.')
  check(!g.inquiries.some(i=>i.role===change.role && i.from===change.from &&
    ['open','challenged','covered'].includes(i.status)), 'An inquiry already exists for this duty.')
  check(controllers(g,board(g).filter(a=>independent(g,a,change)).map(a=>a.id)).size>=2,
    'Coverage requires two independent board members outside the handover.')
  check(g.actors.some(a=>a.kind==='person' && has(a,'director') && independent(g,a,change)),
    'An independent director must be available.')
  if(g.requireHealth)check(!onLeave(g,change.from,change.role,ctx.now),'Leave is active for that duty.')
  const packet={id,...change,author:actor.id,version:g.version,at:ctx.now,
    reason:text(cmd.reason,'Reason'),rules:{...g.charter}}
  g.inquiries.unshift({...packet,digest:ctx.hash(packet),status:'open',notices:[],attestations:[],
    outages:[],accepted:false,until:null,due:null})
}

// The local simulator clock stands for healthy service unless an incident is
// logged. Merge reported outages once. A production adapter must supply signed
// positive health coverage and treat missing telemetry as unknown.
function responseDeadline(item:Inquiry) {
  if(item.notices.length<2) return null
  let lastEnd=Math.max(...item.notices.map(n=>Date.parse(n.at)))
  let due=lastEnd+item.rules.noticeHours*hour
  for(const span of [...item.outages].sort((a,b)=>Date.parse(a.start)-Date.parse(b.start))) {
    const start=Math.max(lastEnd,Date.parse(span.start)), end=Date.parse(span.end)
    if(start<due && end>start) {
      due+=end-start
      lastEnd=end
    }
  }
  return new Date(due).toISOString()
}
function onLeave(g:Governance,actor:string,role:string,at:string){
  return g.leave?.some(l=>l.approval&&l.epoch===epoch(g,actor,role)&&l.actor===actor&&l.role===role&&Date.parse(l.until)>Date.parse(at))
}
// Only positively certified intervals count. Overlapping incidents override
// all healthy readings. Unobserved intervals must be certified or held.
export function healthComplete(item:{due?:string|null;notices:{at:string}[];health?:{start:string;end:string}[];outages?:{start:string;end:string}[]}){
  if(!item.due)return false
  const begin=Math.max(...item.notices.map(n=>Date.parse(n.at)))
  const end=Date.parse(item.due)
  const covered=[...(item.health??[]),...(item.outages??[])].map(s=>[Date.parse(s.start),Date.parse(s.end)]).sort((a,b)=>a[0]-b[0])
  let cursor=begin
  for(const [start,stop] of covered){
    if(start>cursor)break
    cursor=Math.max(cursor,stop)
  }
  return cursor>=end
}
function handleInquiry(g:Governance,item:Inquiry,cmd:Command,ctx:Context,actor:Actor) {
  const at=ctx.now
  const record=event(actor,at)
  const director=has(actor,'director') && independent(g,actor,item)
  const witness=has(actor,'board') && independent(g,actor,item)
  if (cmd.type==='gov.restore') {
    check(item.status==='covered','There is no acting appointment.')
    check(director,'An independent director must confirm restoration.')
    if(g.requireHealth)text(cmd.evidence,'Restoration evidence')
    const evidence=cmd.evidence?text(cmd.evidence,'Restoration evidence'):null
    cutover(g,item,actor,at,'restore')
    item.status='restored'
    item.restoration={...record,evidence}
    return
  }
  const returning=item.status==='challenged' && cmd.type==='gov.respond'
  check((item.status==='open' || returning) && item.version===g.version,'The inquiry is no longer open.')
  if(g.requireHealth&&['gov.attest','gov.cover'].includes(cmd.type)){
    check(!onLeave(g,item.from,item.role,at),'Leave is active.')
    check(healthComplete(item),'Healthy service and clock evidence is missing.')
    check(item.health?.every(h=>has(person(g,h.actor),'director')),'Re-certify changed service authority.')
    if(cmd.type==='gov.cover'){
      check(item.attestations.filter(a=>Date.parse(at)-Date.parse(a.at)<24*hour&&a.actor!==actor.id&&has(person(g,a.actor),'board')).length>=2,'Two fresh findings within 24 hours are required.')
      text(cmd.evidence,'Qualification evidence')
    }
  }
  switch(cmd.type) {
    case 'gov.health': {
      check(g.requireHealth&&director&&item.due,'A director must verify service after notice.')
      check(cmd.start&&cmd.end,'Specify a time interval.')
      const start=Date.parse(cmd.start),end=Date.parse(cmd.end)
      check(start>=Date.parse(item.at)&&end>start&&end<=Date.parse(at),'Certify an elapsed service interval.')
      item.health??=[]
      item.health.push({...record,start:cmd.start,end:cmd.end,evidence:text(cmd.evidence,'Service evidence')})
      break
    }
    case 'gov.respond': {
      check(item.from===actor.id,'Only the incumbent can respond.')
      const evidence=cmd.evidence?text(cmd.evidence,'Response evidence'):null
      item.status='responded'
      item.response={...record,evidence}
      break
    }
    case 'gov.challenge': {
      const evidence=cmd.evidence?text(cmd.evidence,'Challenge'):null
      item.status='challenged'
      item.challenge={...record,evidence}
      break
    }
    case 'gov.notice': {
      check(director || witness,'An independent director or board member must record delivery.')
      check(cmd.channel&&['mail','phone'].includes(cmd.channel),'Choose phone or mail.')
      const evidence=text(cmd.evidence,'Delivery evidence')
      check(!item.notices.some(n=>n.channel===cmd.channel || n.evidence===evidence ||
        same(person(g,n.actor),actor)), 'Use a separate channel, actor and receipt for each notice.')
      item.notices.push({...record,channel:cmd.channel,evidence})
      item.due=responseDeadline(item)
      break
    }
    case 'gov.outage': {
      check(director,'An independent director must certify this incident.')
      check(cmd.start&&cmd.end,'Specify a time interval.')
      const start=Date.parse(cmd.start),end=Date.parse(cmd.end)
      check(start>=Date.parse(item.at) && end>start && end<=Date.parse(at),'Use a past interval inside this inquiry.')
      item.outages.push({...record,start:cmd.start,end:cmd.end,evidence:text(cmd.evidence,'Incident evidence')})
      item.due=responseDeadline(item)
      const due=item.due
      item.attestations=item.attestations.filter(a=>due&&Date.parse(a.at)>=Date.parse(due))
      break
    }
    case 'gov.attest': {
      check(witness,'Only independent board members can corroborate unavailability.')
      check(item.due && Date.parse(at)>=Date.parse(item.due),'Complete both notices and wait for the response window.')
      const evidence=text(cmd.evidence,'Independent evidence')
      check(!item.attestations.some(a=>(same(actor,person(g,a.actor))&&(!g.requireHealth||Date.parse(at)-Date.parse(a.at)<24*hour)) || a.evidence===evidence),
        'An independent finding with a different evidence source is required.')
      check(!item.notices.some(n=>n.evidence===evidence),'A notice receipt cannot serve as evidence of inability.')
      item.attestations.push({...record,evidence})
      break
    }
    case 'gov.cover': {
      check(director,'An independent director must approve this appointment.')
      check(item.due && Date.parse(at)>=Date.parse(item.due),'The response window must elapse first.')
      check(item.accepted,'The proposed deputy must accept first.')
      check(controllers(g,item.attestations.filter(a=>!same(actor,person(g,a.actor)) &&
        has(person(g,a.actor),'board')).map(a=>a.actor)).size>=2,'Two independent findings are required.')
      pair(g,item)
      const until=atPlus(at,item.rules.actingHours)
      const evidence=cmd.evidence?text(cmd.evidence,'Qualification evidence'):null
      cutover(g,item,actor,at,'acting')
      Object.assign(item,{status:'covered',coveredAt:at,until,appointment:{...record,evidence}})
      break
    }
    default: throw new Error('Unknown succession command.')
  }
}

export function apply(g:Governance,cmd:Command,ctx:Context) {
  const actor=person(g,ctx.actor.id)
  check(Number.isFinite(Date.parse(ctx.now)),'A valid clock is required.')
  if (!g.formed) return found(g,cmd,ctx,actor)
  if(['gov.endSeat','gov.confirmEnd','gov.disputeEnd','gov.closeSeat','gov.resign','gov.recover','gov.certify','gov.support','gov.acceptSeat','gov.contest','gov.restoreBoard'].includes(cmd.type))
    return recovery(g,actor,cmd,ctx)
  if(cmd.type==='gov.leave'){
    check(g.requireHealth&&cmd.role&&cmd.until&&has(actor,cmd.role)&&!controls.has(cmd.role),'Choose a current operating duty.')
    const duration=Date.parse(cmd.until)-Date.parse(ctx.now)
    check(duration>0&&duration<=366*24*hour,'Use a future date within one year.')
    g.leave??=[]
    g.leave.push({...event(actor,ctx.now),id:ctx.id,epoch:epoch(g,actor.id,cmd.role),roster:g.roster,version:g.version,role:cmd.role,until:cmd.until,evidence:text(cmd.evidence,'Leave evidence')})
    return
  }
  if(cmd.type==='gov.approveLeave'){
    const leave=g.leave?.find(item=>item.id===cmd.id)
    check(leave&&!leave.approval&&leave.version===g.version&&leave.roster===g.roster&&
      Date.parse(leave.until)>Date.parse(ctx.now),'Review the current duty and leave terms.')
    check(has(actor,'director')&&!same(actor,person(g,leave.actor)),'Only an independent director can approve leave.')
    leave.approval=event(actor,ctx.now)
    for(const item of g.inquiries){
      if(item.from===leave.actor&&item.role===leave.role&&['open','challenged'].includes(item.status))item.status='leave'
    }
    return
  }
  const id=cmd.id??ctx.id
  const p=g.proposals.find(item=>item.id===id)
  const i=g.inquiries.find(item=>item.id===id)
  if(cmd.type==='gov.propose' || cmd.type==='gov.inquire') {
    check(typeof id==='string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id) && !p && !i,'Use a unique case ID.')
    return cmd.type==='gov.propose'?propose(g,cmd,ctx,actor,id):inquire(g,cmd,ctx,actor,id)
  }
  const item=p??i
  check(item,'No matching governance case.')
  if(p?.chambers) return decide(g,p,cmd,ctx,actor)
  if(cmd.type==='gov.accept') {
    check(item.status==='open' && item.to===actor.id && !item.accepted,
      'Only the proposed incoming holder can accept once.')
    item.accepted=true
    item.acceptance=event(actor,ctx.now)
    return
  }
  if (p) return decide(g,p,cmd,ctx,actor)
  check(i,'No matching inquiry.')
  return handleInquiry(g,i,cmd,ctx,actor)
}

// Local protected decisions. Weights belong to offices. Both constituencies
// ratify K + G, while only the board decides executive recall.
function snapshot(g:Governance) {
  const collective=g.collective
  check(collective,'Missing electorate.')
  const seats=(body:'board'|'executives',role:string)=>collective[body].map(({actor,weight,vacant})=>{
    if(vacant)return {actor,weight,vacant:true,controller:null}
    const a=person(g,actor)
    check(has(a,role),'The electorate changed.')
    return {actor,weight:number(weight,'Seat weight',1,10000),controller:a.controller,epoch:epoch(g,actor,role)}
  })
  const board=seats('board','board'), executives=seats('executives','executive')
  check(!board.some(b=>executives.some(e=>e.controller===b.controller)), 'The two bodies must be independent.')
  return {board,executives}
}

function validateSlate(g:Governance,successors:string[] | undefined):asserts successors is string[] {
  check(g.collective,'No collective decision profile is enrolled.')
  check(Array.isArray(successors) && successors.length===g.collective.executives.length,
    'Every seat must have a replacement.')
  check(controllers(g,successors).size===successors.length,'Each replacement must be independently controlled.')
  for(const id of successors) {
    const nominee=person(g,id)
    if(g.joint)check(qualified(g,id),'Choose nominees outside protected offices.')
    check(!g.actors.some(a=>same(a,nominee) && ['publisher','board','executive'].some(role=>has(a,role))),
      'Select incoming officers outside the current board, publisher and executive seats.')
  }
}

function proposeCollective(g:Governance,cmd:Command,ctx:Context,actor:Actor,id:string) {
  check(g.collective && cmd.kind,'No collective decision profile is enrolled.')
  check(!recoveryPlan(g).needed,'Quorum unavailable. Restore vacant seats first.')
  const electorate=snapshot(g)
  const paired=cmd.kind==='paired'
  const chambers=paired?electorate:{board:electorate.board}
  const eligible=Object.values(chambers).flat().filter(s=>!s.vacant).map(s=>s.actor)
  const change:{charter?:Charter;delayHours?:number;successors?:string[]}={}
  if(paired) {
    change.charter=charter(cmd.charter,Math.min(...Object.values(chambers).map(seats=>controllers(g,seats.map(s=>s.actor)).size)))
    change.delayHours=number(cmd.delayHours,'Delay hours',1,168)
  } else {
    validateSlate(g,cmd.successors)
    change.successors=[...cmd.successors]
  }
  const packet={id,kind:cmd.kind,title:text(cmd.title,'Title'),version:g.version,
    source:g.formation.digest,predecessor:structuredClone(g.collective),rules:{...g.charter},
    author:actor.id,at:ctx.now,expiresAt:atPlus(ctx.now,720),electorate,chambers,eligible,...change}
  g.proposals.unshift({...packet,digest:ctx.hash(packet),votes:[],acceptances:[],
    accepted:paired,status:'open',readyAt:null})
}

function collectiveTally(p:Ballot) {
  const chambers:Record<string,Totals>={}
  check(p.chambers,'Missing electorate.')
  for(const [body,seats] of Object.entries(p.chambers)) {
    const weights={yes:0,no:0,abstain:0}
    const approving=new Set()
    let total=0
    for(const seat of seats) {
      check(seat.weight,'Missing seat weight.')
      total+=seat.weight
      const vote=p.votes.find(v=>v.actor===seat.actor)
      if(!vote) continue
      weights[vote.choice]+=seat.weight
      if(vote.choice==='yes') approving.add(seat.controller)
    }
    const {yes,no,abstain}=weights
    const needed=Math.ceil(p.rules.threshold*total/100)
    const quorum=Math.ceil(p.rules.quorum*total/100)
    const passed=yes>no && yes>=needed && yes+no+abstain>=quorum && approving.size>=p.rules.minControllers
    chambers[body]={...weights,distinct:approving.size,needed,quorum,total,passed}
  }
  return {chambers,passed:!p.dispute && Object.values(chambers).every(c=>c.passed)}
}

function decideCollective(g:Governance,p:Proposal,cmd:Command,ctx:Context,actor:Actor) {
  const now=Date.parse(ctx.now)
  check(g.collective&&p.predecessor&&p.acceptances&&p.expiresAt,'Incomplete collective decision.')
  check(now<Date.parse(p.expiresAt),'The proposal expired. Reopen with a new snapshot.')
  check(ctx.hash(snapshot(g))===ctx.hash(p.electorate) && ctx.hash(g.collective)===ctx.hash(p.predecessor),
    'The electorate changed. Open a fresh proposal.')
  const record={...event(actor,ctx.now),digest:p.digest}
  switch(cmd.type) {
    case 'gov.dispute':
      if(p.kind==='slate') {
        check(p.successors,"Missing executive slate.")
        const parties=[...p.successors,...p.predecessor.executives.map(s=>s.actor)]
        check(!parties.some(id=>same(actor,person(g,id))),'Only an independent party may dispute the slate electorate.')
      }
      p.dispute={...record,evidence:text(cmd.evidence,'Electorate dispute evidence')}
      p.status='disputed'
      return
    case 'gov.vote':
      check(p.eligible.includes(actor.id),'This actor cannot vote on this proposal.')
      check(cmd.choice&&['yes','no','abstain'].includes(cmd.choice),'Unknown ballot choice.')
      check(!p.votes.some(v=>v.actor===actor.id),'Only one ballot per eligible office.')
      p.votes.push({...record,choice:cmd.choice})
      if(collectiveTally(p).passed) p.readyAt??=atPlus(ctx.now,p.predecessor.delayHours)
      else if(p.votes.length===p.eligible.length) p.status='rejected'
      return
    case 'gov.accept':
      check(p.successors&&p.successors.includes(actor.id) && !p.acceptances.some(a=>a.actor===actor.id),
        'Only an incoming officer can accept once.')
      p.acceptances.push(record)
      p.accepted=p.acceptances.length===p.successors.length
      return
    case 'gov.activate':
      break
    default: throw new Error('Unknown collective action.')
  }
  check(has(actor,'publisher') && !same(actor,person(g,p.author)) &&
    ![...p.eligible,...(p.successors??[])].some(id=>same(actor,person(g,id))),
    'An independent publisher must authorize activation.')
  const result=collectiveTally(p)
  check(result.passed && p.readyAt,'All required constituencies must approve independently.')
  check(now>=Date.parse(p.readyAt),'The predecessor waiting period is still active.')
  check(p.accepted,'The entire incoming slate must accept.')
  if(p.kind==='slate') {
    validateSlate(g,p.successors)
    // Preflight every handover before making any changes to credentials.
    const successors=p.successors
    const moves=p.predecessor.executives.map(({actor:from},i)=>({id:p.id,role:'executive',from,to:successors[i]}))
    for(const move of moves) cutover(g,move,actor,ctx.now,'slate')
  } else {
    g.collective.version++
    check(p.delayHours,'Missing decision delay.')
    g.collective.delayHours=p.delayHours
    g.version++
    check(p.charter,'Missing charter.')
    g.charter={...p.charter}
    g.history.push({...record,version:g.version,charter:{...g.charter},collective:structuredClone(g.collective)})
    for(const item of [...g.proposals,...g.inquiries]) if(['open','challenged'].includes(item.status)) item.status='stale'
  }
  p.status='activated'
  p.activation={...record,result}
}
