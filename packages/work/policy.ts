import type {Actor,Command,Context,Mission,Task,WorkState} from './types.ts'
// Per-realm provider ledgers count calls at claim and reserve the full
// monetary ceiling until a result or an operator-confirmed settlement arrives.
function check(ok:unknown,message:string): asserts ok {if(!ok)throw Error(message)}
export function configure(state:WorkState,cmd:Command,ctx:Context){
  const {provider,budget,calls,workers}=cmd
  check(typeof provider==='string'&&/^[^\p{Cc}\p{Cf}]{1,80}$/u.test(provider),'Choose a provider account.')
  check(typeof budget==='number'&&typeof calls==='number'&&[budget,calls].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=1e12),'Use whole, nonnegative quota units.')
  check(Array.isArray(workers)&&new Set(workers).size===workers.length&&workers.every(id=>
    ctx.actors.some(a=>a.id===id&&a.kind!=='person'&&a.scope&&a.provider===provider)),'Choose registered workers for this provider.')
  const q=(state.quotas??[]).find(q=>q.provider===provider)??{spent:0,reserved:0,used:0,revision:0,provider}
  check(budget>=q.spent+q.reserved&&calls>=q.used,'Quota cannot discard live commitments.')
  const updated=Object.assign(q,{budget,calls,workers:[...workers],revision:q.revision+1,by:ctx.actor.id,at:ctx.now})
  if(!(state.quotas??=[]).includes(updated))state.quotas.push(updated)
  fenceWorkers(state,ctx.actors)
}

function authorized(state:WorkState,actor:Actor,m:Mission,t:Task,action:string){
  check(actor?.scope?.missionIds?.includes(m.id)&&actor.scope.actions?.includes(action)&&
    actor.controller&&actor.scope.maxCost>=t.cap,'Task outside the workload grant.')
  const q=state.quotas?.find(q=>q.provider===actor.provider)
  check(q&&q.workers.includes(actor.id),'The owner must approve a provider quota for this worker.')
  check(t.automation===true,'Automation not authorized for this task.')
  const visited=new Set()
  function linked(item:Task){
    if(visited.has(item.id))return
    visited.add(item.id)
    check(item.automation===true&&item.sources.every(id=>m.memory.some(n=>n.id===id&&!n.supersededBy&&n.audience==='workers')),
      'A dependency is restricted to members.')
    for(const id of item.requires)linked(m.tasks.find(v=>v.id===id)!)
  }
  linked(t)
  return q
}
export function reserve(state:WorkState,actor:Actor,m:Mission,t:Task,action:string){
  const q=authorized(state,actor,m,t,action)
  check(q.used<q.calls&&q.spent+q.reserved+t.cap<=q.budget,'Provider quota exhausted.')
  q.used++
  q.reserved+=t.cap
  return {provider:q.provider,quotaRevision:q.revision,call:q.used}
}
export function settle(state:WorkState,t:Task,cost:number){
  const provider=t.lease?.provider
  if(!provider)return
  const q=state.quotas?.find(q=>q.provider===provider)
  check(q&&q.reserved>=t.cap,'Missing provider reservation.')
  q.reserved-=t.cap
  q.spent+=cost
}
export function guard(state:WorkState,actor:Actor,m:Mission,t:Task,action:string){
  const q=authorized(state,actor,m,t,action)
  if(t.lease)check(t.lease.provider===q.provider&&actor.controller===t.lease.controller&&t.lease.actor===actor.id,
    'Grant no longer covers lease.')
}
export function fenceWorkers(state:WorkState,actors:Actor[]){
  for(const m of state.missions)for(const t of m.tasks){
    if(t.status!=='running'||!t.lease?.provider)continue
    const actor=actors.find(a=>a.id===t.lease?.actor)
    try{
      check(actor,'Worker removed.')
      guard(state,actor,m,t,'work.submit')
      check(actor.roles.includes(t.role),'Worker role withdrawn.')
    }catch{
      t.status='uncertain'
      t.fence++
    }
  }
}
function visible(state:WorkState,actor:Actor,m:Mission,t:Task,now:number){
  check(m.status==='active','Inactive mission.')
  const reviewing=t.status==='review'
  const action=reviewing?'work.review':t.status==='ready'?'work.claim':'work.submit'
  const q=authorized(state,actor,m,t,action)
  check(actor.roles.includes(reviewing?'reviewer':t.role),'Wrong capability.')
  if(reviewing){
    check(t.results.at(-1)!.lease.controller!==actor.controller,'Shared controller.')
  }else if(t.status==='running'){
    guard(state,actor,m,t,action)
    check(t.lease&&Date.parse(t.lease.until)>now,'Lease expired.')
  }else{
    check(t.status==='ready'&&actor.scope&&actor.scope.actions.includes('work.submit')&&actor.scope.actions.includes('work.renew')&&
      q.used<q.calls&&q.spent+q.reserved+t.cap<=q.budget&&m.spent+m.reserved+t.cap<=m.budget,'Unavailable.')
  }
  return {missionId:m.id,taskId:t.id,status:t.status,fence:t.fence,role:t.role,cap:t.cap,title:t.title,provider:q.provider,
    ...(t.lease?{leaseId:t.lease.id,until:t.lease.until,dispatchedAt:t.lease.dispatchedAt}:{})}
}
export function offers(state:WorkState,actor:Actor){
  const result=[]
  for(const m of state.missions)for(const t of m.tasks){
    try{result.push(visible(state,actor,m,t,Date.now()))}catch{/* inaccessible work is undiscoverable */}
  }
  return result
}
function evidence(t:Task){
  const {digest,body,evidence}=t.results.at(-1)!
  return {id:t.id,digest,body,evidence}
}
export function context(state:WorkState,actor:Actor,missionId:string,taskId:string){
  const m=state.missions.find(m=>m.id===missionId)
  const t=m?.tasks.find(t=>t.id===taskId)
  check(m&&t,'Work unavailable.')
  let summary
  try{summary=visible(state,actor,m,t,Date.now())}catch{throw Error('Work unavailable.')}
  if(t.status==='ready')return summary
  return {...summary,objective:m.objective,criteria:t.criteria,
    sources:t.sources.map(id=>{
      const {body,source,category}=m.memory.find(n=>n.id===id)!
      return {id,body,source,category}
    }),
    prerequisites:t.requires.map(id=>evidence(m.tasks.find(v=>v.id===id)!)),
    ...(t.status==='review'?{result:evidence(t)}:{context:t.lease!.context})}
}
