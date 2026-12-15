import type {Actor,Context,Governance,Command,End,Charter} from './types.ts'
// Only a signed appointment end creates a vacancy. Keep the old seat in the
// denominator until its successor takes office. A missing ballot is never a vacancy.
const hour=3600000
const duties=['board','owner','steward','director']
const restricted=[...duties,'executive','registrar','publisher']
function requireThat(ok:unknown,message:string):asserts ok {if(!ok)throw Error(message)}
type BoardView={boardSeats?:{actor:string;weight?:number;vacant?:boolean}[];collective?:{board:{actor:string;weight?:number;vacant?:boolean}[]};charter:Charter}
type Roster=BoardView&Pick<Governance,'actors'|'continuity'>
export const boardSeats=(g:Governance)=>g.collective?.board??g.boardSeats??[]
const board=boardSeats
const until=(now:string,hours:number)=>new Date(Date.parse(now)+hours*hour).toISOString()
const seatHolder=(g:Pick<Governance,'actors'>,id:string)=>g.actors.find(a=>a.id===id&&a.kind==='person')
const evidence=(x:unknown)=>{
  requireThat(typeof x==='string'&&x.trim().length>=3&&x.length<=160,'Provide an independent evidence reference.')
  return x.trim()
}
export function recoveryPlan(g:BoardView){
  const standing=(g.collective?.board??g.boardSeats??[]).map(seat=>{
    requireThat(seat.weight&&Number.isSafeInteger(seat.weight)&&seat.weight>0,'Missing seat weight.')
    return {...seat,weight:seat.weight}
  })
  const participating=standing.filter(s=>!s.vacant)
  const total=standing.reduce((sum,s)=>sum+s.weight,0)
  const minimum=Math.ceil(Math.max(g.charter.threshold,g.charter.quorum)*total/100)
  let weight=participating.reduce((sum,s)=>sum+s.weight,0)
  const targets:string[]=[]
  const lost=standing.filter(s=>s.vacant).sort((a,b)=>b.weight-a.weight)
  for(const seat of lost){
    if(weight>=minimum && participating.length+targets.length>=g.charter.minControllers)break
    weight+=seat.weight
    targets.push(seat.actor)
  }
  return {needed:targets.length,targets}
}
export function qualified(g:Roster,id:string){
  const person=seatHolder(g,id)
  if(!person)return false
  const conflicts=[...(g.collective?.board??g.boardSeats??[]).map(s=>s.actor),...(g.continuity?.reviewers??[]),...(g.continuity?.voters??[])]
  return !g.actors.some(a=>a.controller===person.controller && (conflicts.includes(a.id)||a.roles.some(r=>restricted.includes(r))))
}
export function stale(g:Governance){
  for(const item of [...g.proposals,...g.inquiries,...(g.recoveries??[]),...(g.endings??[])])
    if(['open','challenged'].includes(item.status))item.status='stale'
}
function update(g:Governance,user:Actor,roles:string[],adding:boolean){
  for(const role of roles){
    const key=JSON.stringify([user.id,role])
    g.epochs[key]=(g.epochs[key]??0)+1
  }
  user.roles=adding?[...user.roles,...roles]:user.roles.filter(r=>!roles.includes(r))
}
export function restore(g:Governance,from:string,to:string,mode:string,id:string,actor:Actor,now:string){
  const seat=board(g).find(s=>s.actor===from && s.vacant)
  requireThat(seat&&qualified(g,to),'Vacancy or candidate is no longer eligible.')
  const recipient=seatHolder(g,to)
  requireThat(recipient&&seat.duties,'Missing appointment duties.')
  update(g,recipient,seat.duties,true)
  seat.actor=to
  delete seat.vacant
  delete seat.duties
  delete seat.end
  g.roster++
  g.cutovers.push({id,role:'board',from,to,mode,roster:g.roster,actor:actor.id,at:now})
  stale(g)
}

function endSeat(g:Governance,actor:Actor,end:End){
  const seat=board(g).find(s=>s.actor===actor.id&&!s.vacant)
  requireThat(seat&&actor.roles.includes('board'),'Only an occupied board seat can be vacated.')
  const roles=duties.filter(r=>actor.roles.includes(r))
  Object.assign(seat,{vacant:true,duties:roles,end})
  update(g,actor,roles,false)
  g.roster++
  g.cutovers.push({id:end.id,role:'board',from:actor.id,to:null,mode:end.reason,roster:g.roster,actor:end.actor,at:end.at})
  stale(g)
}
function certification(g:Governance,actor:Actor,cmd:Command,ctx:Context){
  const {now,hash}=ctx
  const id=cmd.id??ctx.id
  const {reviewers,delayHours}=g.continuity!
  const record={actor:actor.id,at:now}
  const authority=hash({board:board(g),version:g.version,roster:g.roster,continuity:g.continuity})
  g.endings??=[]
  if(cmd.type==='gov.endSeat'){
    requireThat(cmd.from&&reviewers.includes(actor.id)&&board(g).some(s=>s.actor===cmd.from&&!s.vacant),'Designated reviewer and occupied board seat required.')
    requireThat(cmd.reason&&['death','term-end'].includes(cmd.reason),'Verified death or appointment end required. Absence and voting behavior are insufficient.')
    requireThat(typeof id==='string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id)&&!g.endings.some(c=>c.id===id),'Use a unique case ID.')
    const packet={id,authority,from:cmd.from,reason:cmd.reason,at:now,readyAt:until(now,delayHours),expiresAt:until(now,delayHours+168)}
    g.endings.unshift({...packet,digest:hash(packet),certificates:[{...record,evidence:evidence(cmd.evidence)}],status:'open'})
    return
  }
  const item=g.endings.find(c=>c.id===id)
  requireThat(item?.status==='open'&&item.authority===authority&&item.digest===cmd.digest&&Date.parse(item.expiresAt)>Date.parse(now),'End-of-appointment decision unavailable.')
  if(cmd.type==='gov.confirmEnd'){
    const source=evidence(cmd.evidence)
    requireThat(reviewers.includes(actor.id)&&!item.certificates.some(c=>c.actor===actor.id||c.evidence===source),'Two independent reviewers and sources required.')
    item.certificates.push({...record,evidence:source})
  }else if(cmd.type==='gov.disputeEnd'){
    item.status='disputed'
    item.challenge={...record,evidence:evidence(cmd.evidence)}
  }else{
    requireThat(actor.roles.includes('publisher')&&item.certificates.length>=2&&Date.parse(now)>=Date.parse(item.readyAt),'Require independent publication after review and notice.')
    const person=seatHolder(g,item.from)
    requireThat(person,'Unknown seat holder.')
    endSeat(g,person,{...record,id,reason:item.reason})
    item.status='activated'
    item.activation=record
  }
}

export function recovery(g:Governance,actor:Actor,cmd:Command,ctx:Context){
  const {now,hash}=ctx
  const id=cmd.id??ctx.id
  const who=actor.id
  requireThat(g.joint&&board(g).length,'No protected board is enrolled.')
  if(cmd.type==='gov.resign'){
    return endSeat(g,actor,{at:now,actor:who,id:ctx.id,reason:'resign',evidence:evidence(cmd.evidence)})
  }
  const {reviewers=[],voters=[],delayHours=0}=g.continuity??{}
  requireThat(reviewers.length>=2&&voters.length>=2&&Number.isInteger(delayHours)&&delayHours>0&&delayHours<=336,'No authorized recovery route. Affected powers remain frozen.')
  const group=[...reviewers,...voters].map(i=>seatHolder(g,i))
  requireThat(group.every(a=>a&&!a.roles.some(r=>restricted.includes(r)))&&new Set(group.map(a=>a!.controller)).size===group.length,'Recovery authorities unavailable or conflicted.')
  if(['gov.endSeat','gov.confirmEnd','gov.disputeEnd','gov.closeSeat'].includes(cmd.type))return certification(g,actor,cmd,ctx)
  const {needed,targets}=recoveryPlan(g)
  requireThat(needed>0,'Structural quorum loss is required. Refusal and absence do not end an appointment.')
  const eligible=(successors:unknown):successors is string[]=>Array.isArray(successors)&&successors.length===needed&&successors.every(i=>qualified(g,i))&&
    new Set(successors.map(i=>seatHolder(g,i)!.controller)).size===needed
  const certificate=()=>({actor:who,at:now,evidence:evidence(cmd.evidence)})
  const authority=hash({board:board(g),charter:g.charter,version:g.version,roster:g.roster,continuity:g.continuity})
  g.recoveries??=[]
  if(cmd.type==='gov.recover'){
    requireThat(reviewers.includes(who),'A designated reviewer must certify vacancies.')
    requireThat(typeof id==='string'&&/^[a-zA-Z0-9_-]{1,128}$/.test(id)&&!g.recoveries.some(i=>i.id===id),'Invalid or repeated case ID.')
    requireThat(eligible(cmd.successors),'Choose exactly enough independent successors.')
    const packet={id,authority,targets,successors:cmd.successors,at:now,readyAt:until(now,delayHours),expiresAt:until(now,delayHours+168)}
    g.recoveries.unshift({...packet,digest:hash(packet),certificates:[certificate()],votes:[],acceptances:[],status:'open'})
    return
  }
  const item=g.recoveries.find(i=>i.id===id)
  requireThat(item?.status==='open' && item.digest===cmd.digest&&item.authority===authority && eligible(item.successors) &&
    Date.parse(now)<Date.parse(item.expiresAt),'Stale, challenged or expired recovery.')
  switch(cmd.type){
    case 'gov.contest':
      item.status='disputed'
      item.challenge=certificate()
      return
    case 'gov.certify':{
      const next=certificate()
      requireThat(reviewers.includes(who)&&!item.certificates.some(c=>c.actor===who||c.evidence===next.evidence),'Independent vacancy confirmation required.')
      item.certificates.push(next)
      return
    }
    case 'gov.support':
      requireThat(voters.includes(who)&&!item.votes.includes(who),'Only designated recovery voters may approve once.')
      item.votes.push(who)
      return
    case 'gov.acceptSeat':
      requireThat(item.successors.includes(who)&&!item.acceptances.includes(who),'Only nominated successors may accept once.')
      item.acceptances.push(who)
      return
    case 'gov.restoreBoard':
      requireThat(actor.roles.includes('publisher') && ![...group,...item.successors.map(i=>seatHolder(g,i))].some(a=>a!.controller===actor.controller),
        'Independent publisher required.')
      requireThat(Date.parse(now)>=Date.parse(item.readyAt)&&item.certificates.length>=2&&
        item.votes.length>=Math.ceil(voters.length*2/3)&&item.acceptances.length===needed,'Wait for notice, certifications, two-thirds approval and all acceptances.')
      for(const [index,target] of targets.entries())restore(g,target,item.successors[index],'recovery',id,actor,now)
      item.status='activated'
      item.activation={actor:who,at:now}
      return
    default:throw Error('Unsupported recovery action.')
  }
}
