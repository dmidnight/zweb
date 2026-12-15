import {initial} from '../governance/index.ts'
import {hash} from './index.ts'
import processChange from '../../examples/process-change.json' with {type:'json'}

import type {User, Approval} from './index.ts'
export type Founder=ReturnType<typeof participant>
export type Formation={
  packet:{id:string,name:string,mission:string,rules:ReturnType<typeof rules>,participants:Founder[],creator:string,expiresAt:string,collective?:boolean},
  digest:string,consents:{proof:Approval,actor:string,at:string}[]
}
const tasks=['member','designer','reviewer','applicant','officer','examiner','analyst','developer','auditor','appeals','reconciler','buyer']
const seats={
  board:['board','steward','owner','director'],
  executive:['executive'],
  publisher:['publisher','registrar'],
  voter:[],reviewer:[]
}
const defaults={quorum:66,threshold:66,minControllers:2,noticeHours:24,actingHours:168}
function check(ok:unknown,message:string):asserts ok{if(!ok)throw Object.assign(Error(message),{status:422})}
export function participant({id,name}:User,seat:string){
  check(Object.hasOwn(seats,seat),'Unrecognized founding seat.')
  check(typeof id==='string'&&id&&typeof name==='string'&&name.trim(),'Missing founder identity.')
  return {id,name,seat,roles:[...tasks,...seats[seat as keyof typeof seats]],weight:1}
}
export function rules(mission:string){
  return {charter:{...defaults,mission},procedure:hash(processChange),delayHours:24,
    policy:'web5.joint/1',continuityDelayHours:24,requiresHealthEvidence:true}
}
export function validRoster(p:Pick<Formation['packet'],'participants'|'collective'>){
  const count=(seat:string)=>p.participants.filter(m=>m.seat===seat).length
  return count('board')>=2&&count('publisher')===1&&(p.collective?count('executive')>=2:!count('executive'))&&
    ((!count('reviewer')&&!count('voter'))||(count('reviewer')>=2&&count('voter')>=2))
}
export function jointGovernance(formation:Formation,realm:string,name:string,user:User,now:string){
  const {packet:p,digest,consents}=formation
  check(p.id===realm&&p.name===name&&hash(p)===digest&&hash(p.rules)===hash(rules(p.mission)),'Incorrect formation packet.')
  check(validRoster(p)&&p.participants.length<=64&&p.participants.some(m=>m.id===p.creator&&m.seat==='board'),'A complete founding roster is required.')
  check(Date.parse(p.expiresAt)>Date.parse(now),'Founding packet expired.')
  const participants=p.participants
  const ids=participants.map(m=>m.id)
  check(ids.includes(user.id)&&new Set(ids).size===ids.length&&consents.length===ids.length,'Incomplete or repeated founder.')
  const intent=hash(['web5.command.v1','/api/founding/consent',{id:realm,digest}])
  const keys=new Set()
  const actors=participants.map(m=>{
    check(hash(participant(m,m.seat))===hash(m),'Invalid founding roles.')
    const consent=consents.find(c=>c.actor===m.id)
    const proof=consent?.proof
    check(proof?.userId===m.id&&proof.digest===intent&&proof.type==='web5.approve.v1'&&proof.publicKey&&
      !keys.has(proof.publicKey)&&consent&&Date.parse(consent.at)<=Date.parse(now),'Missing independent founding signature.')
    keys.add(proof.publicKey)
    return {id:m.id,name:m.name,roles:[...m.roles],kind:'person',controller:m.id}
  })
  const g=initial(actors,{formed:true,name,hash,now,nonce:realm})
  g.joint=true
  g.requireHealth=true
  g.charter={...p.rules.charter}
  g.formation={packet:p,digest,founders:ids,consents:consents.map(({actor,at})=>({actor,at,digest}))}
  g.history=[{version:1,digest,charter:{...g.charter},actor:user.id,at:now}]
  const by=(seat:string)=>participants.filter(m=>m.seat===seat)
  const seat=(m:Founder)=>({actor:m.id,weight:m.weight})
  if(!p.collective)g.boardSeats=by('board').map(seat)
  if(p.collective){
    g.collective={version:1,delayHours:p.rules.delayHours,board:by('board').map(seat),executives:by('executive').map(seat)}
    g.history[0].collective=structuredClone(g.collective)
  }
  if(by('reviewer').length)g.continuity={reviewers:by('reviewer').map(m=>m.id),voters:by('voter').map(m=>m.id),delayHours:p.rules.continuityDelayHours}
  return g
}
