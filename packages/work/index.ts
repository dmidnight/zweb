import type {Actor,Command,Context,Mission,Note,Result,Review,Task,WorkState} from './types.ts'
export type * from './types.ts'
import {configure,reserve,settle,guard} from './policy.ts'
export {offers,context,fenceWorkers} from './policy.ts'
// Commands change one realm snapshot atomically at the host.
// No provider call is made. Execution reports and settlement evidence are supplied
// by the actor, and remain separate from the independent review.
function check(ok:unknown, reason:string): asserts ok {
  if (!ok) throw new Error(reason)
}
function text(s:unknown) {
  check(typeof s === 'string' && s.trim() && s.length <= 2000, 'Enter between 1 and 2,000 characters.')
  return s.trim()
}
function cents(n:unknown,min=0) {
  check(typeof n==='number' && Number.isSafeInteger(n) && n>=min && n<=1e12, 'Enter a valid USD amount.')
  return n
}
function task(id:string,title:string,criteria:string,role:string,cap:number,requires:string[]=[],sources:string[]=[]):Task {
  return {id,title,criteria,role,cap,requires,sources,status:requires.length?'blocked':'ready',
    fence:0,lease:null,results:[],reviews:[],settlements:[]}
}
function mission(id:string,title:string,objective:string,budget:number,metric:string,owner:string):Mission {
  return {id,title,objective,budget,metric,owner,status:'active',spent:0,reserved:0,tasks:[],memory:[],outcomes:[]}
}
export function initial(actors:Pick<Actor,'id'|'roles'>[]=[]):WorkState {
  const factory=mission('factory','Release reliability','Reduce time to verified release without increasing regressions.',50000,
    'Median hours from commit to verified release · guardrail: reopened defects per release',
    actors.find(a=>a.roles.includes('owner'))?.id??'owner')
  factory.tasks=[
    task('baseline','Measure the release baseline','Attach the median time and sample size for the last ten releases.','analyst',1200),
    task('build','Prepare a reproducible build','Provide the source revision, environment and output digest.','developer',3200),
    task('validate','Verify the candidate','Rebuild from a clean environment and compare both digests.','runner',1600,['build']),
    task('report','Compare release performance','Compare duration and reopened defects to the frozen baseline.','analyst',800,['baseline','validate'])
  ]
  return {missions:[factory]}
}
function invalidate(m:Mission,seed:(task:Task)=>boolean) {
  // Tasks can only reference older tasks, so creation order is topological.
  const dirty=new Set<string>()
  for(const t of m.tasks) {
    if(!seed(t)&&!t.requires.some(id=>dirty.has(id))) continue
    dirty.add(t.id)
    t.fence++
    if(t.lease) t.status='uncertain'
    else t.status='blocked'
  }
  for(const o of m.outcomes) if(o.support.some(s=>dirty.has(s.id))) o.stale=true
}
function refresh(m:Mission) {
  const accepted=new Set(m.tasks.filter(t=>t.status==='accepted').map(t=>t.id))
  for(const t of m.tasks) if(['ready','blocked'].includes(t.status))
    t.status=t.requires.every(id=>accepted.has(id))?'ready':'blocked'
}
export function apply(state:WorkState,cmd:Command,ctx:Context) {
  const {actor,now,id,hash}=ctx
  const at=Date.parse(now)
  check(Number.isFinite(at),'Invalid simulation clock.')
  const has=(role:string)=>actor.roles.includes(role)
  const owner=has('owner')&&actor.kind==='person'
  const stamp={actor:actor.id,at:now,id}
  if(cmd.type==='work.quota'){
    check(owner,'Only human owners set provider quotas.')
    return configure(state,cmd,ctx)
  }
  if(cmd.type==='work.create') {
    check(owner,'A human owner creates missions.')
    check(!state.missions.some(m=>m.id===id),'Mission exists.')
    state.missions.unshift(mission(id,text(cmd.title),text(cmd.objective),cents(cmd.budget,1),text(cmd.metric),actor.id))
    return
  }
  const m=state.missions.find(item=>item.id===cmd.missionId)
  check(m,'Mission not found.')
  const t=m.tasks.find(item=>item.id===cmd.taskId)
  if(actor.scope){
    check(actor.scope.missionIds.includes(m.id)&&actor.scope.actions.includes(cmd.type),'Mission outside grant.')
    if(cmd.type!=='work.note'){
      check(t,'Unknown task.')
      guard(state,actor,m,t,cmd.type)
    }
  }
  if(cmd.type==='work.pause'||cmd.type==='work.resume') {
    const pause=cmd.type==='work.pause'
    check(owner,'A human owner controls this mission.')
    check(m.status===(pause?'active':'paused'),'Mission status changed.')
    m.status=pause?'paused':'active'
    if(pause) for(const item of m.tasks) if(item.status==='running'){
      item.status='uncertain'
      item.fence++
    }
    return
  }
  if(cmd.type==='work.reconcile') {
    check(owner,'Only a human owner can reconcile.')
    check(t?.lease && cmd.leaseId===t.lease.id && (t.status==='uncertain'||Date.parse(t.lease.until)<=at),'No matching interrupted or expired lease.')
    const charge=cents(cmd.cost)
    check(charge<=t.cap,'Charge exceeds the reserved amount.')
    const evidence=text(cmd.evidence)
    settle(state,t,charge)
    t.settlements.push({...stamp,lease:t.lease,cost:charge,evidence})
    m.reserved-=t.cap
    m.spent+=charge
    t.fence++
    t.lease=null
    t.status='blocked'
    refresh(m)
    return
  }
  if(cmd.type==='work.note') {
    check(owner||has('analyst'),'An analyst or owner records context.')
    if(actor.scope)check(m.status==='active','Resume the mission first.')
    check(cmd.category==='observation'||cmd.category==='hypothesis'||cmd.category==='decision','Choose a note type.')
    check(cmd.category!=='decision'||owner,'Decisions require the owner.')
    const entry:Note={...stamp,category:cmd.category,body:text(cmd.body),source:text(cmd.source)}
    if(cmd.audience!==undefined){
      check(cmd.audience==='members'||cmd.audience==='workers'&&owner,'Only the owner can authorize worker disclosure.')
      entry.audience=cmd.audience
    }
    if(actor.scope){
      check(cmd.category!=='decision'&&!cmd.replaces,'Workers may only append untrusted reports.')
      entry.untrusted=true
      entry.controller=actor.controller
    }
    if(cmd.replaces) {
      const old=m.memory.find(n=>n.id===cmd.replaces&&!n.supersededBy)
      check(old,'Only a current entry can be corrected.')
      check(owner||old.actor===actor.id,'Only the author or owner can correct this entry.')
      old.supersededBy=id
      entry.replaces=old.id
      invalidate(m,item=>item.sources.includes(old.id))
      for(const item of m.tasks) item.sources=item.sources.map(s=>s===old.id?id:s)
      refresh(m)
    }
    m.memory.push(entry)
    return
  }
  check(m.status==='active','Resume the mission first.')
  if(cmd.type==='work.propose') {
    check(has('analyst')||owner,'An analyst or owner proposes work.')
    const {role,requires=[],sources=[]}=cmd
    check(typeof role==='string'&&['analyst','runner','developer'].includes(role),'Unknown capability.')
    check(!m.tasks.some(v=>v.id===id),'Task exists.')
    check(Array.isArray(requires)&&requires.every(r=>m.tasks.some(v=>v.id===r)),'Unknown prerequisite.')
    check(Array.isArray(sources)&&sources.every(s=>m.memory.some(n=>n.id===s&&!n.supersededBy)),'Unknown or outdated source.')
    const item=task(id,text(cmd.title),text(cmd.criteria),role,cents(cmd.cap,1),[...new Set(requires)],[...new Set(sources)])
    check(item.cap<=m.budget,'Request exceeds the total mission budget.')
    if(cmd.automation===true){
      check(item.sources.length<=24&&item.requires.length<=24,'Limit automated tasks to 24 notes and 24 prerequisites.')
      check(owner,'A human owner must approve automated processing.')
      check(item.sources.every(id=>m.memory.find(n=>n.id===id)?.audience==='workers')&&
        item.requires.every(id=>m.tasks.find(t=>t.id===id)?.automation),'All context and prerequisites need worker disclosure approval.')
      item.automation=true
    }
    m.tasks.push({...item,proposal:stamp})
    refresh(m)
    return
  }
  if(cmd.type==='work.observe') {
    check(owner||has('analyst'),'An analyst or owner records outcomes.')
    check(m.tasks.length&&m.tasks.every(item=>item.status==='accepted'),'Verify all tasks before measuring.')
    check(cmd.guardrail==='improved'||cmd.guardrail==='stable'||cmd.guardrail==='worse','Specify the guardrail result.')
    m.outcomes.push({...stamp,measurement:text(cmd.measurement),evidence:text(cmd.evidence),guardrail:cmd.guardrail,
      support:m.tasks.map(item=>({id:item.id,review:item.reviews.at(-1)!.id}))})
    return
  }
  check(t,'Task not found.')
  if(cmd.type==='work.claim') {
    check(has(t.role)&&actor.controller,'The worker needs the required capability and a known controller.')
    check(t.status==='ready'&&cmd.fence===t.fence,'Task changed or already claimed.')
    check(m.spent+m.reserved+t.cap<=m.budget,'Not enough unreserved budget.')
    const support=t.requires.map(r=>m.tasks.find(v=>v.id===r)!.reviews.at(-1)!.id)
    if(actor.scope)check(actor.scope.actions.includes('work.submit')&&actor.scope.actions.includes('work.renew')&&(!cmd.provider||cmd.provider===actor.provider),'Provider or submission grant mismatch.')
    const allocation=actor.scope?reserve(state,actor,m,t,cmd.type):{}
    t.lease={...stamp,...allocation,controller:actor.controller,until:new Date(at+3600000).toISOString(),fence:t.fence+1,
      context:hash({objective:m.objective,criteria:t.criteria,sources:t.sources,support})}
    t.status='running'
    t.fence++
    m.reserved+=t.cap
    return
  }
  if(cmd.type==='work.submit'||cmd.type==='work.renew') {
    check(t.lease&&t.status==='running'&&t.fence===cmd.fence&&t.lease.id===cmd.leaseId,'Stale lease.')
    check(has(t.role)&&t.lease.actor===actor.id&&actor.controller===t.lease.controller,'Lease not held by this worker.')
    check(at<Date.parse(t.lease.until),'Lease expired. Reconcile before retry.')
    if(cmd.type==='work.renew'){
      if(cmd.dispatch===true){
        check(t.lease.provider&&!t.lease.dispatchedAt,'Provider call already dispatched or unavailable.')
        t.lease.dispatchedAt=now
        return
      }
      const until=Math.min(Date.parse(t.lease.at)+4*3600000,at+3600000)
      check(until>Date.parse(t.lease.until),'No renewal available.')
      t.lease.until=new Date(until).toISOString()
      return
    }
    check(!t.lease.provider||t.lease.dispatchedAt,'Record a single provider dispatch before submission.')
    const result:Omit<Result,'digest'>={...stamp,lease:t.lease,body:text(cmd.body),cost:cents(cmd.cost),evidence:text(cmd.evidence)}
    check(result.cost<=t.cap,'Cost exceeds lease.')
    if(cmd.model){
      check(typeof cmd.model==='object'&&'name' in cmd.model&&'revision' in cmd.model,'Invalid model.')
      result.model={name:text(cmd.model.name),revision:text(cmd.model.revision)}
    }
    settle(state,t,result.cost)
    t.results.push({...result,digest:hash(result)})
    t.status='review'
    t.lease=null
    m.reserved-=t.cap
    m.spent+=result.cost
    return
  }
  if(cmd.type==='work.resolve'){
    const dispute=t.disputes?.find(d=>d.id===cmd.disputeId&&!d.resolution)
    check(dispute&&t.status==='disputed'&&t.results.at(-1)!.digest===dispute.digest,'No matching dispute.')
    check(actor.kind==='person'&&(owner||has('reviewer'))&&actor.controller&&
      ![dispute.controller,t.results.at(-1)!.lease.controller].includes(actor.controller),'An independent human must resolve this dispute.')
    check(cmd.verdict==='return'||cmd.verdict==='review','Return for correction or require another review.')
    dispute.resolution={...stamp,evidence:text(cmd.evidence),verdict:cmd.verdict}
    t.fence++
    t.status=cmd.verdict==='review'?'review':'ready'
    return
  }
  if(cmd.type==='work.dispute'||cmd.type==='work.review'&&cmd.verdict==='dispute'){
    const result=t.results.at(-1)
    check(['review','accepted'].includes(t.status)&&result&&result.digest===cmd.digest,'Dispute requires the current result.')
    check((owner||has('reviewer'))&&actor.controller,'Only owners and reviewers report disputes.')
    const finding={...stamp,digest:result.digest,evidence:text(cmd.evidence),reason:text(cmd.reason),
      controller:actor.controller,independent:actor.controller!==result.lease.controller}
    invalidate(m,item=>item===t)
    ;(t.disputes??=[]).push(finding)
    t.status='disputed'
    refresh(m)
    return
  }
  if(cmd.type==='work.review') {
    const result=t.results.at(-1)
    check(t.status==='review'&&result&&result.digest===cmd.digest,'Review requires the current result.')
    check(has('reviewer')&&actor.controller && actor.controller!==result.lease.controller&&actor.id!==result.actor,'A reviewer under independent control is required.')
    check(cmd.verdict==='accept'||cmd.verdict==='return','Choose a verdict.')
    const verdict:Review={...stamp,digest:cmd.digest,verdict:cmd.verdict,evidence:text(cmd.evidence)}
    if(actor.scope){
      check(!t.reviews.some(v=>v.digest===cmd.digest&&v.controller===actor.controller),'Duplicate controller recommendation.')
      verdict.controller=actor.controller
      verdict.advisory=true
      const conflict=t.reviews.some(v=>v.digest===cmd.digest&&v.advisory&&v.verdict!==cmd.verdict)
      t.reviews.push(verdict)
      if(conflict){
        ;(t.disputes??=[]).push({...verdict,controller:actor.controller,reason:'Contradictory recommendations',independent:true})
        t.status='disputed'
        t.fence++
      }
      return
    }
    t.reviews.push(verdict)
    t.status=cmd.verdict==='accept'?'accepted':'ready'
    t.fence++
    refresh(m)
    return
  }
  throw new Error('Unknown work command.')
}
