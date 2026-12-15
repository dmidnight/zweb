// A machine grant is also the permanent binding of one signing key. A revoked
// key can never be re-enrolled to inherit an old lease or revive descendants.
import {p256} from '@noble/curves/p256'
import {hexToBytes} from '@noble/hashes/utils'
import {hash} from './index.ts'
import type {Command} from '../types.ts'
import {actorsAt} from '../governance/index.ts'

const roles=['analyst','developer','runner','reviewer','designer','controller','cashier','oracle']
const actions=['work.claim','work.renew','work.submit','work.review','work.dispute','work.note','case.act',
  'resource.observe','dispatch.claim','dispatch.release','dispatch.receipt']
const keys=['missionIds','caseIds','accountIds','actions'] as const
type Scope=Record<(typeof keys)[number],string[]>&{maxCost:number}
type Subject={id:string,roles:string[],kind:string}
type Grant=Subject&{
  name:string,publicKey:string,issuer:string,controller:string,provider:string,scope:Scope,
  expiresAt:string,parent:string|null,createdAt:string,revokedAt?:string,revokedBy?:string
}
type Proof={type:string,userId:string,origin:string,publicKey:string,expiresAt:string,signature:string,digest:string}
type Task={id:string,cap:number,status:string,lease?:{actor:string}|null,fence:number}
type State={
  delegation?:{grants:Grant[]}
  governance:Parameters<typeof actorsAt<Subject>>[0]
  work:{missions:{id:string,tasks:Task[]}[]}
}
type Context={actor?:Subject&{scope?:Scope},proof?:Partial<Proof>,now:string,id:string,realm:string,head:string}

const validTime=(s:unknown):s is string=>typeof s==='string'&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString()===s
const text=(s:unknown):s is string=>typeof s==='string'&&s.trim()===s&&s.length>0&&s.length<=80&&!/[\p{Cc}\p{Cf}]/u.test(s)
const list=(a:unknown):a is string[]=>Array.isArray(a)&&a.length<=256&&new Set(a).size===a.length&&a.every(s=>typeof s==='string'&&s.length>0&&s.length<=160)
function check(ok:unknown,msg:string):asserts ok{if(!ok)throw Error(msg)}
export const machineId=(publicKey:string)=>'machine:'+hash(publicKey).slice(7)
function validKey(k:unknown):k is string{
  if(typeof k!=='string'||!/^0[23][a-f0-9]{64}$/.test(k))return false
  try{p256.ProjectivePoint.fromHex(k).assertValidity();return true}catch{return false}
}
export function verifyProof(proof:Partial<Proof>|undefined,origin:unknown,path:string,body:unknown,now:string){
  const digest=hash(['web5.machine.v1',origin,path,body,proof?.expiresAt])
  check(proof?.type==='web5.machine.v1'&&typeof origin==='string'&&origin===proof.origin&&validKey(proof.publicKey)&&
    proof.userId===machineId(proof.publicKey)&&digest===proof.digest&&validTime(proof.expiresAt)&&
    Date.parse(proof.expiresAt)>Date.parse(now)&&Date.parse(proof.expiresAt)<=Date.parse(now)+120000&&
    typeof proof.signature==='string'&&/^[0-9a-f]{128}$/.test(proof.signature)&&
    p256.verify(hexToBytes(proof.signature),hexToBytes(digest.slice(7)),hexToBytes(proof.publicKey),{lowS:true}),'Invalid or expired workload assertion.')
  return true
}
export function init(state:Pick<State,"delegation">):asserts state is Required<Pick<State,"delegation">>{state.delegation??={grants:[]}}
function index(state:Pick<State,"delegation"|"governance">,now:string){
  const members:Subject[]=actorsAt(state.governance,now)
  const owners=new Set(members.filter(a=>a.kind==='person'&&a.roles.includes('owner')).map(a=>a.id))
  const present=new Set(members.filter(a=>a.kind==='person').map(a=>a.id))
  const live=new Map<string,Grant>()
  // A parent must already exist at issuance. Topological iteration also fails
  // closed on missing or circular ancestry.
  for(const g of state.delegation?.grants??[]){
    if(!g.revokedAt&&owners.has(g.issuer)&&present.has(g.controller)&&Date.parse(g.expiresAt)>Date.parse(now)&&
       (!g.parent||live.has(g.parent)))live.set(g.id,g)
  }
  return live
}
export const active=(state:{governance:unknown},id:string,now:string)=>index(state as State,now).has(id)
export function actors(state:State,now:string){
  return [...index(state,now).values()].map(({id,name,kind,controller,provider,roles,scope,expiresAt})=>
    ({id,name,kind,controller,provider,roles,scope,expiresAt}))
}
function stringId(value:unknown){return typeof value==='string'?value:''}
export function assertScope(state:State,a:Subject&{scope?:Scope},cmd:Command){
  check(a.scope,'Action outside workload scope.')
  check(a.scope.actions.includes(cmd.type),'Action outside workload scope.')
  if(cmd.type.startsWith('work.')){
    check(a.scope.missionIds.includes(stringId(cmd.missionId)),'Mission outside workload scope.')
    if(cmd.type==='work.claim'){
      const task=state.work.missions.find(m=>m.id===cmd.missionId)?.tasks.find(t=>t.id===cmd.taskId)
      check(task&&task.cap<=a.scope.maxCost,'Task exceeds per-lease cost ceiling.')
    }
  }else if(cmd.type==='resource.observe'){
    check(a.roles.includes('oracle')&&a.scope.accountIds.includes(stringId(cmd.accountId)),'Account outside oracle scope.')
  }else{
    check(a.scope.caseIds.includes(stringId(cmd.caseId)),'Case outside workload scope.')
    if(cmd.type.startsWith('dispatch.'))check(a.roles.includes('runner'),'Runner required.')
  }
}
function validScope(scope:Partial<Scope>):scope is Scope {
  return Object.keys(scope).every(k=>[...keys,'maxCost'].includes(k))&&keys.every(k=>list(scope[k]))&&typeof scope.maxCost==='number'
}
export function apply(state:State,cmd:Command,ctx:Context){
  const {actor,now,proof}=ctx
  if(actor?.id.startsWith('machine:') || proof?.type==='web5.machine.v1'){
    check(actor && proof && actor.id===proof.userId && active(state,actor.id,now),'Inactive workload.')
    verifyProof(proof,proof.origin,'/api/machine/command',{realm:ctx.realm,id:ctx.id,head:ctx.head,cmd},now)
    assertScope(state,actor,cmd)
    return false
  }
  if(!cmd.type.startsWith('delegate.'))return false
  check(actor?.kind==='person','A human sponsor is required.')
  init(state)
  const grants=state.delegation.grants
  const owner=actor.roles.includes('owner')
  if(cmd.type==='delegate.revoke'){
    const g=grants.find(g=>g.id===cmd.grantId)
    check(g&&!g.revokedAt&&(owner||g.controller===actor.id),'Only a controller or owner can revoke an existing grant.')
    g.revokedAt=now
    g.revokedBy=actor.id
    afterApply(state,cmd,ctx)
    return true
  }
  check(owner&&cmd.type==='delegate.grant','Owner authorization required.')
  const {name,kind,publicKey,controller,provider,expiresAt,parent=null}=cmd
  check(text(name)&&text(provider)&&/^[A-Za-z0-9_.:-]{1,80}$/.test(provider)&&(kind==='agent'||kind==='system')&&validKey(publicKey),'Invalid workload name, provider, type or compressed P-256 public key.')
  const id=machineId(publicKey)
  check(!grants.some(g=>g.id===id),'A workload key can be enrolled only once.')
  check(typeof controller==='string'&&actorsAt(state.governance,now).some((a:Subject)=>a.id===controller&&a.kind==='person'),'An enrolled controller is required.')
  check(validTime(expiresAt)&&Date.parse(expiresAt)>Date.parse(now)&&Date.parse(expiresAt)-Date.parse(now)<=365*86400000,'Expiry must be within one year.')
  check(cmd.scope&&typeof cmd.scope==='object','Invalid assignment scope.')
  const scope={accountIds:[],...cmd.scope} as Partial<Scope>
  check(validScope(scope)&&
    Number.isSafeInteger(scope.maxCost)&&scope.maxCost>=0&&scope.maxCost<=1e12,'Invalid assignment scope.')
  check(scope.actions.length&&scope.actions.every(a=>actions.includes(a))&&list(cmd.roles)&&cmd.roles.length&&cmd.roles.every(r=>roles.includes(r)),
    'Unsupported workload permissions.')
  if(parent!==null){
    check(typeof parent==='string','Child grant exceeds its parent.')
    const p=index(state,now).get(parent)
    check(p&&p.kind===kind&&p.controller===controller&&p.provider===provider&&p.expiresAt>=expiresAt&&p.scope.maxCost>=scope.maxCost&&
      cmd.roles.every(r=>p.roles.includes(r))&&keys.every(k=>scope[k].every(x=>p.scope[k].includes(x))),'Child grant exceeds its parent.')
  }
  grants.push({id,name,kind,publicKey,roles:cmd.roles,controller,provider,scope,parent,expiresAt,issuer:actor.id,createdAt:now})
  return true
}
export function afterApply(state:State,_cmd:Command,{now}:{now:string}){
  if(!state.delegation)return
  const live=index(state,now)
  for(const g of state.delegation.grants){
    if(!live.has(g.id)&&!g.revokedAt&&Date.parse(g.expiresAt)>Date.parse(now)){
      g.revokedAt=now
      g.revokedBy='policy'
    }
  }
  for(const m of state.work?.missions??[])for(const t of m.tasks){
    if(t.status==='running'&&t.lease?.actor?.startsWith('machine:')&&!live.has(t.lease.actor)){
      t.status='uncertain'
      t.fence++
    }
  }
}
