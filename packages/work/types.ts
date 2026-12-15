export type Actor = {
  id: string
  roles: string[]
  controller: string
  kind?: string
  provider?: string
  scope?: {actions:string[],missionIds:string[],maxCost:number}
}
export type Context = {actor:Actor, actors:Actor[], now:string, id:string, hash:(input:unknown)=>string}
export type {Command} from '../types.ts'
export type Stamp = {actor:string,at:string,id:string}
export type Lease = Stamp & {
  controller:string,until:string,context:string,fence:number,
  provider?:string,quotaRevision?:number,call?:number,dispatchedAt?:string
}
export type Settlement = Stamp & {lease:Lease,cost:number,evidence:string}
export type Result = Settlement & {body:string,digest:string,model?:{name:string,revision:string}}
export type Review = Stamp & {
  digest:string,verdict:'accept'|'return',evidence:string,controller?:string,advisory?:boolean
}
export type Dispute = Stamp & {
  controller:string,digest:string,evidence:string,reason:string,independent:boolean,
  resolution?:Stamp & {evidence:string,verdict:'review'|'return'}
}
export type Task = {
  id:string,title:string,criteria:string,role:string,cap:number,requires:string[],sources:string[],
  status:'ready'|'blocked'|'review'|'accepted'|'uncertain'|'running'|'disputed',fence:number,
  lease:Lease|null,results:Result[],reviews:Review[],settlements:Settlement[],disputes?:Dispute[],
  automation?:boolean,proposal?:Stamp
}
export type Note = Stamp & {
  body:string,source:string,category:'observation'|'hypothesis'|'decision',
  audience?:'members'|'workers',untrusted?:boolean,controller?:string,supersededBy?:string,replaces?:string
}
export type Outcome = Stamp & {
  measurement:string,evidence:string,guardrail:'improved'|'stable'|'worse',
  support:{id:string,review:string}[],stale?:boolean
}
export type Mission = {
  id:string,title:string,objective:string,budget:number,metric:string,owner:string,status:'active'|'paused',
  spent:number,reserved:number,tasks:Task[],memory:Note[],outcomes:Outcome[]
}
export type Quota = {
  provider:string,budget:number,calls:number,workers:string[],revision:number,
  spent:number,reserved:number,used:number,by:string,at:string
}
export type WorkState = {missions:Mission[],quotas?:Quota[]}
