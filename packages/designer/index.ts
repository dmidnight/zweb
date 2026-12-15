// Compact, deterministic process compiler. Never evaluate user-supplied code.
import {assure} from './assurance.ts'
import * as cases from '../cases/index.ts'

import type {Actor,Hash,Data} from '../types.ts'

export type Action={id:string,kind:'person'|'agent'|'system',role:string,requires:string[],independentOf:string[],evidence:string[],effect?:string}
export type Definition={profile:'process/1',object:string,objective:string,actions:Action[]}
type Context=Data & {id:string,actor:Actor,actors:Actor[],hash:Hash,now:string,policy?:string,designer:DesignerState}
type Input=Data & {type:string,draftId:string,process:string,revision?:number,name?:string,level?:string,from?:{draftId:string,version:string},decision:string,note:string,reason:string,packet:string}
type Version={digest:string,authors:string[],definition:Definition,changes:ReturnType<typeof diff>,parent:string|null,mergeParent?:string,secondParentChanges?:ReturnType<typeof diff>}
type Item=ReturnType<typeof cases.initial>['items'][number]
export type Draft={
  id:string,name:string,process:string,level:string,policy:string,governance:string,base:string,
  versions:Version[],authors:string[],head:string,revision:number,history:Data[],changeCase:Item,
  firstParty?:boolean,firstPartyOwner?:string,definition:Definition,stage:string,checks?:unknown,
  report:ReturnType<typeof report>,review:{by:string,controller:string,note:string,at:string,report:string,command:string},
  approval:{by:string,controller:string,packet:string,at:string,command:string},packet:string
}
export type DesignerState={definitions:Definition[],drafts:Draft[],selfManagedOwner?:string,releases:{
  process:string,generation:number,draftId:string,head:string,at:string,packet:string,firstParty?:boolean,assurance?:string
}[]}
function require(ok:unknown, reason:string):asserts ok { if (!ok) throw new Error(reason) }
const levels=['standard','enhanced','high','formal']
const validId = (id:unknown):id is string => typeof id === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(id) &&
  !['constructor','prototype'].includes(id)
function fields(record:unknown, keys:string[]):asserts record is Data {
  require(record && typeof record==='object' && !Array.isArray(record),'Expected an object')
  for (const k of Object.keys(record)) require(keys.includes(k),'Unsupported field: '+k)
}
function symbols(ids:unknown, name:string):string[] {
  require(Array.isArray(ids) && ids.length<=48 && ids.every(validId) &&
    new Set(ids).size===ids.length, name+' requires unique lowercase identifiers')
  return [...ids].sort()
}

export function compile(def:unknown):Definition {
  fields(def,['profile','object','objective','actions'])
  require(def.profile==='process/1' && validId(def.object),'Use process/1 and a valid process ID')
  require(typeof def.objective==='string' && def.objective.trim() && def.objective.length<=2000,'Provide an objective (up to 2,000 characters)')
  require(Array.isArray(def.actions) && def.actions.length>0 && def.actions.length<=48,'Define 1 to 48 actions')
  const actions = new Map<string,Action>(), ancestors = new Map<string,Set<string>>(), ordered:Action[]=[]
  for (const a of def.actions) {
    fields(a,['id','kind','role','evidence','requires','independentOf','effect'])
    require(validId(a.id) && !actions.has(a.id),'Action IDs must be unique lowercase identifiers')
    require(validId(a.role) && typeof a.kind==='string' && ['person','agent','system'].includes(a.kind), a.id+' needs a valid role and actor kind')
    require(a.effect===undefined || validId(a.effect),a.id+' has an invalid effect')
    const evidence = symbols(a.evidence,a.id+' evidence')
    require(evidence.length,a.id+' needs at least one evidence type')
    actions.set(a.id,{id:a.id,kind:a.kind as Action['kind'],role:a.role,requires:symbols(a.requires,a.id+' inputs'),
      independentOf:symbols(a.independentOf,a.id+' independence'),evidence,...(a.effect?{effect:a.effect}:{})})
  }
  const waiting = new Set()
  function visit(id:string):Set<string> {
    if (ancestors.has(id)) return ancestors.get(id)!
    const a = actions.get(id)
    require(a,'Missing dependency: '+id)
    require(!waiting.has(id),'Circular dependency at '+id)
    waiting.add(id)
    const prior = new Set(a.requires)
    for (const r of a.requires) for (const p of visit(r)) prior.add(p)
    for (const r of a.independentOf) require(prior.has(r),id+' must depend on '+r+' to require independence')
    waiting.delete(id)
    ancestors.set(id,prior)
    ordered.push(a)
    return prior
  }
  for (const id of [...actions.keys()].sort()) visit(id)
  return {profile:'process/1',object:def.object,objective:def.objective.trim(),actions:ordered}
}

export function diff(base:Definition|null|undefined,target:Definition) {
  const changes=[]
  if (base?.objective!==target.objective) changes.push({id:'Objective',field:'text',before:base?.objective??null,after:target.objective})
  const a = new Map(base?.actions.map(x=>[x.id,x]))
  const b = new Map(target.actions.map(x=>[x.id,x]))
  for (const id of [...new Set([...a.keys(),...b.keys()])].sort()) {
    const prev=a.get(id),next=b.get(id)
    if(!prev||!next) changes.push({id,field:'action',before:prev??null,after:next??null})
    else for(const key of ['kind','role','requires','independentOf','evidence','effect'] as const) {
      if(JSON.stringify(prev[key])!==JSON.stringify(next[key])) changes.push({id,field:key,before:prev[key]??null,after:next[key]??null})
    }
  }
  return changes
}

function roster(def:Definition,actors:Actor[]) {
  const matches=def.actions.map(a=>actors.filter(x=>x.controller && x.kind===a.kind && x.roles.includes(a.role)))
  const result=new Map<string,Actor>()
  let budget=5000
  function assign(i:number):boolean {
    if (i===matches.length) return true
    if (--budget<0) return false
    const action=def.actions[i]
    for(const actor of matches[i]) {
      if (action.independentOf.some(p=>result.get(p)!.controller===actor.controller)) continue
      result.set(action.id,actor)
      if (assign(i+1)) return true
      result.delete(action.id)
    }
    return false
  }
  if(!assign(0)) {
    const missing=def.actions.filter((_,i)=>!matches[i].length)
    throw new Error(missing.length?'No assigned actor for '+missing.map(x=>x.kind+' · '+x.role).join(', '):
      budget<0?'Assignment search limit reached':'No independent assignment satisfies all actions')
  }
  return result
}

// Disposable engine. No command, effect or simulation artifact escapes into live cases.
export function run(source:unknown,context:unknown) {
  const ctx=context as Context
  const def=compile(source)
  const assigned=roster(def,def.object==='process-change'?ctx.actors:ctx.actors.filter(a=>!a.id.startsWith('internal:')))
  const data=cases.initial(),caseId='simulation'
  const env={...ctx,actor:ctx.actors.find(a=>a.kind==='person')??ctx.actor,definitions:[def],now:'2026-01-01T12:00:00.000Z'}
  let index=0
  const execute=(cmd:{type:string}&Data,actor=env.actor)=>cases.apply(data,cmd,{...env,actor,id:'sim-'+(++index)})
  execute({type:'case.open',title:'Process simulation',caseId,process:def.object})
  const trace=[]
  for (const a of def.actions) {
    const actor=assigned.get(a.id)!
    const cmd={type:'case.act',caseId,revision:data.items[0].revision,action:a.id,
      outcome:'accept',evidence:'Fixture: '+a.evidence.join(', ')}
    const denied:string[]=[],scenarios:string[]=[]
    const attempt=(trial:typeof data,command:Data & {type:string},principal=actor)=>cases.apply(trial,command,{...env,id:'probe-'+(++index),actor:principal})
    function refusal(label:string,code:string,command:Data & {type:string},principal:Actor & {validUntil?:string},trial=structuredClone(data)) {
      let rejected=false
      try { attempt(trial,command,principal) }
      catch (e) {
        if(!(e instanceof Error && 'code' in e && e.code===code)) throw e
        rejected=true
      }
      require(rejected,'Expected refusal: '+a.id+' · '+label)
      denied.push(label)
    }
    refusal('missing evidence','invalid',{...cmd,evidence:''},actor)
    refusal('missing role','blocked',cmd,{...actor,roles:[]})
    refusal('expired authority','forbidden',cmd,{...actor,validUntil:env.now})
    refusal('stale revision','stale',{...cmd,revision:cmd.revision-1},actor)
    if(a.independentOf.length) refusal('controller conflict','blocked',cmd,
      {...actor,controller:assigned.get(a.independentOf[0])!.controller})
    if(a.requires.length) {
      const expired=structuredClone(data)
      expired.items[0].facts[a.requires[0]].validUntil=env.now
      refusal('expired dependency','blocked',cmd,actor,expired)
      const returned=structuredClone(data)
      attempt(returned,{...cmd,outcome:'return'})
      refusal('unchanged return','blocked',{...cmd,revision:cmd.revision+1},actor,returned)
      scenarios.push('return')
      if(a.kind==='person'){
        const deniedCase=structuredClone(data)
        attempt(deniedCase,{...cmd,outcome:'deny'})
        scenarios.push('denial')
        const may=(role:'appeal'|'resolve')=>ctx.actors.find(candidate=>cases.permissions(deniedCase.items[0],candidate,env.now)[role])
        const appellant=may('appeal')
        if(appellant){
          attempt(deniedCase,{type:'case.appeal',caseId,revision:cmd.revision+1,evidence:'Fixture appeal'},appellant)
          scenarios.push('appeal')
          const officer=may('resolve')
          if(officer){
            attempt(deniedCase,{type:'case.resolve',caseId,revision:cmd.revision+2,evidence:'Fixture remand',outcome:'reopen'},officer)
            scenarios.push('reopen')
          }
        }
      }
    }
    execute(cmd,actor)
    require(data.items[0].facts[a.id],a.id+' did not establish a milestone')
    trace.push({action:a.id,actor:actor.id,denied,scenarios,effect:a.effect??null})
  }
  return trace
}

export function initial(definitions:unknown[]):DesignerState {
  return {definitions:structuredClone(definitions) as Definition[],drafts:[],releases:[]}
}
const active=(state:DesignerState,key:string)=>state.definitions.find(x=>x.object===key)
const lock=(state:DesignerState,key:string,ctx:Context)=>ctx.hash({definition:active(state,key)??null,
  generation:state.releases.filter(x=>x.process===key).length})
function requireFresh(state:DesignerState,d:Draft,ctx:Context) {
  require(d.base===lock(state,d.process,ctx),'The base changed. Fork against the current release.')
  require(d.governance===lock(state,'process-change',ctx) && d.policy===(ctx.policy??'local'),
    'Policy changed. Rebase by forking a new draft.')
}
// The local publication protocol has six adapters. A successor G may tighten
// dependencies or separation, but cannot drop a gate, require fabricated
// evidence, or add an action that the runtime would silently ignore.
const gates=[
  ['revise','agent','designer','draft-revision'],
  ['compare','system','compiler','semantic-diff'],
  ['simulate','system','runner','comparison-report'],
  ['review','person','reviewer','independent-verdict'],
  ['approve','person','publisher','signed-packet'],
  ['activate','system','registry','activation-check']
]
function checkProcedure(def:Definition) {
  require(def.actions.length===gates.length,'Publication requires all six supported gates.')
  gates.forEach(([id,kind,role,proof],i)=>{
    const a=def.actions.find(item=>item.id===id)
    require(a && a.kind===kind && a.role===role && !a.effect &&
      a.evidence.length===1 && a.evidence[0]===proof && (!i||a.requires.includes(gates[i-1][0])) &&
      (kind!=='person'||a.independentOf.includes('revise')),
      'Unsupported publication rule for '+id+'. Preserve the publication boundary.')
  })
}
function openChange(state:DesignerState,d:Draft,ctx:Context) {
  const procedure=active(state,'process-change')
  require(procedure,'Missing process-change authority')
  checkProcedure(procedure)
  const data=cases.initial()
  cases.apply(data,{type:'case.open',caseId:d.id,process:'process-change',title:d.name},
    {...ctx,definitions:[procedure],id:ctx.id+'-open'})
  return data.items[0]
}
// Automation steps use roster-bound local principals. Review and publication
// always use the actor who submitted the corresponding outer command.
function advance(item:Item,ctx:Context,action:string,evidence:string,outcome='accept') {
  const rule=item.definition.actions.find(a=>a.id===action)!
  const data={items:[item]}
  const actor=rule.kind==='person'?ctx.actor:ctx.actors.find(a=>
    a.kind===rule.kind && (!ctx.actors.some(x=>x.id==='internal:compiler') || a.id.startsWith('internal:')) && a.roles.includes(rule.role) &&
    cases.available(data,item.id,{...ctx,actor:a}).some(r=>r.id===action && r.eligible))
  require(actor,'No eligible '+rule.kind+' for '+action+'.')
  cases.apply(data,{type:'case.act',caseId:item.id,action,evidence,outcome,revision:item.revision},
    {...ctx,actor,id:ctx.id+'-'+action})
  return data.items[0]
}
// A namespace is fixed to one approval mode on first draft. Low-risk notes
// have no executable integration points. The compiler rejects unknown fields.
function requireFirstParty(state:DesignerState,d:Draft,ctx:Context,definition=d.definition) {
  require(ctx.actor?.kind==='person' && ctx.actor.id===state.selfManagedOwner &&
    ctx.actor.roles.includes('owner') && ctx.actor.controller===d.firstPartyOwner,
    'Only the self-managed founding owner can change this record process.')
  require(d.level==='standard' && /^notes-[a-z]/.test(d.process) &&
    definition.actions.every(a=>a.kind==='person' && a.role==='member' && !a.effect &&
      a.evidence.length===1 && a.evidence[0]==='note' && !a.independentOf.length),
    'First-party publication is restricted to internal notes. Use a notes- process ID, person steps, member role and note evidence only.')
  require(d.authors.every(id=>id===d.firstPartyOwner),'This revision has an independent contributor.')
}

export function checkRequest(source:unknown,draft:unknown,context:unknown) {
  const state=source as DesignerState,d=draft as Draft,ctx=context as Context
  return report(state,d,{...ctx,previewAssurance:true}).request
}
function report(state:DesignerState,d:Draft,ctx:Context) {
  requireFresh(state,d,ctx)
  const {hash}=ctx
  const level=ctx.level??'standard'
  if(!ctx.assurance) require(level==='standard' && d.level==='standard','Unsupported verification level. No downgrade allowed.')
  const target=compile(d.definition)
  if(d.firstParty) requireFirstParty(state,d,ctx,target)
  if(d.process==='process-change') checkProcedure(target)
  const baseline=active(state,d.process)
  const trace=run(target,ctx)
  const changes=diff(baseline?compile(baseline):null,target)
  let previous=null
  if (baseline) {
    try { previous=run(baseline,ctx) }
    catch (e) { previous={blocked:e instanceof Error?e.message:String(e)} }
  }
  const ir={profile:'process-ir/1-compact',object:d.process,steps:target.actions}
  const subject={source:hash(d.definition),ir:hash(ir),dependencies:hash([d.base,d.governance]),
    compiler:hash('compact/1'),target:hash(target),semantics:hash('case/1:accept'),
    policy:hash([d.policy,d.governance,d.base,d.level]),assumptions:hash('fixture inputs; no live delivery')}
  if(d.firstParty) subject.policy=hash([subject.policy,'first-party',d.firstPartyOwner])
  const statement='Complete all milestones in order and reject missing evidence, roles and conflicting controllers.'
  const bundle={subject:hash(subject),trace,previous,changes,statement}
  const manifest={profile:'verification-manifest/1',level:'standard',subject,obligations:[
    {id:'case-trace',method:'vectors',statement:hash(statement),evidence:hash(bundle)}]}
  return assure({manifest,bundle,ir},d,ctx)
}

function packet(d:Draft,ctx:Context) {
  return ctx.hash({profile:'local-publication/1',draftId:d.id,head:d.head,governance:d.governance,
    policy:d.policy,base:d.base,review:d.review,report:d.report,reviewFact:d.changeCase.facts.review})
}
function may(actor:Actor|undefined,role:string):asserts actor is Actor {
  require(actor?.controller && actor.roles.includes(role),'This action requires the '+role+' role.')
}
function independent(d:Draft,actor:Actor) {
  if(d.firstParty && actor.kind==='person' && actor.controller===d.firstPartyOwner)return
  require(!d.authors.includes(actor.controller),'Choose an actor independent of every draft author.')
}
const note=(x:unknown)=>typeof x==='string' && x.trim().length>0 && x.length<=1000
function record(d:Draft,cmd:Input,ctx:Context,info:Data={}) {
  if(d.firstParty) info.assurance='first-party'
  d.revision++
  d.history.push({revision:d.revision,at:ctx.now,by:ctx.actor.id,type:cmd.type,...info})
}
function save(d:Draft,cmd:Input,ctx:Context,other?:Draft) {
  const definition=compile(cmd.definition)
  if(d.firstParty)requireFirstParty(ctx.designer,d,ctx,definition)
  require(definition.object===d.process,'Changing the process ID requires a new process')
  require(note(cmd.reason),'Provide the reason for this change (up to 1,000 characters).')
  const authors=[...new Set([...d.authors,...(other?.authors??[]),ctx.actor.controller])]
  const next={parent:d.head,definition,reason:cmd.reason,by:ctx.actor.id,at:ctx.now,command:ctx.id,authors,
    changes:diff(d.definition??null,definition),
    ...(other?{mergeParent:other.head,secondParentChanges:diff(other.definition,definition)}:{})}
  const head=ctx.hash(next)
  d.changeCase=advance(d.changeCase,ctx,'revise',head)
  d.authors=authors
  d.head=head
  d.versions.push({...next,digest:d.head})
  d.definition=definition
  Object.assign(d,{stage:'draft',report:null,review:null,packet:null,approval:null})
  record(d,cmd,ctx,{head:d.head,note:cmd.reason})
}

export function apply(state:DesignerState,input:Data,context:unknown) {
  const cmd=input as Input,ctx:Context={...context as Context,designer:state}
  const {actor,hash}=ctx
  let d=state.drafts.find(x=>x.id===cmd.draftId)
  if (cmd.type==='design.draft') {
    may(actor,'designer')
    require(!d && /^[a-zA-Z0-9_-]{1,80}$/.test(cmd.draftId) && typeof cmd.draftId==='string','Use a unique draft ID.')
    require(validId(cmd.process),'Process ID must start with a lowercase letter.')
    const source=state.drafts.find(x=>x.id===cmd.from?.draftId)
    const fork=source?.versions.find(v=>v.digest===cmd.from?.version)
    if(cmd.from) require(fork && source?.process===cmd.process,'Unknown parent revision')
    const baseline=active(state,cmd.process)
    const definition=cmd.definition??fork?.definition??baseline
    require(definition,'Supply the first definition for a new process')
    const name=cmd.name??cmd.process
    require(note(name) && name.length<=100,'Enter a short branch name.')
    d={id:cmd.draftId,name,process:cmd.process,level:cmd.level??source?.level??'standard',
      policy:ctx.policy??'local',governance:lock(state,'process-change',ctx),base:lock(state,cmd.process,ctx),
      versions:[] as Version[],authors:fork?.authors??[],head:fork?.digest??null,revision:0,history:[] as Data[]} as Draft
    const peers=state.drafts.filter(p=>p.process===d!.process)
    const firstParty=cmd.firstParty??source?.firstParty??peers[0]?.firstParty??false
    require(typeof firstParty==='boolean' && peers.every(p=>!!p.firstParty===firstParty),
      'A process cannot switch approval modes. Use the original review requirements.')
    if(firstParty){
      require(!baseline || state.releases.some(r=>r.process===d!.process && r.firstParty),
        'Existing independent definitions cannot be reclassified.')
      d.firstParty=true
      d.firstPartyOwner=actor.controller
    }
    require(levels.includes(d.level),'Invalid verification level.')
    if(source) require(levels.indexOf(d.level)>=levels.indexOf(source.level),'Cannot downgrade a fork.')
    d.changeCase=openChange(state,d,ctx)
    save(d,{...cmd,definition,reason:cmd.reason??(fork?'Forked a revision':'Opened draft')},ctx)
    state.drafts.push(d)
    return
  }
  require(d,'Unknown draft')
  if(d.firstParty)requireFirstParty(state,d,ctx)
  require(d.stage!=='withdrawn','A withdrawn branch is immutable. Fork to resume.')
  require(d.stage!=='active','Published revisions are immutable. Start a new draft.')
  require(cmd.revision===d.revision,'Draft changed. Refresh before retrying.')
  switch(cmd.type) {
    case 'design.withdraw':
      may(actor,'designer')
      require(d.authors.includes(actor.controller),'Only a draft author can withdraw it.')
      require(note(cmd.reason),'Provide a withdrawal reason.')
      d.stage='withdrawn'
      record(d,cmd,ctx,{note:cmd.reason})
      return
    case 'design.merge': {
      may(actor,'designer')
      const other=state.drafts.find(x=>x.id===cmd.from?.draftId)
      require(other && other!==d && other.process===d!.process && other.head===cmd.from?.version,
        'Select a current revision of another branch for this process.')
      require(levels.indexOf(d.level)>=levels.indexOf(other.level),'Cannot downgrade a merged branch.')
      require(cmd.resolved===true,'Review differences from both parents and confirm your resolution.')
      save(d,cmd,ctx,other)
      return
    }
    case 'design.save':
      may(actor,'designer')
      save(d,cmd,ctx)
      return
    case 'design.simulate': {
      may(actor,'designer')
      require(d.stage==='draft','Save a revision before running another simulation.')
      require(!d.changeCase.returned,'Save a revision that addresses the review before submitting again.')
      if(ctx.assurance)d.checks=cmd.checks??null
      const result=report(state,d,ctx)
      const compared=advance(d.changeCase,ctx,'compare',hash(result.bundle.changes))
      d.changeCase=advance(compared,ctx,'simulate',hash(result))
      d.report=result
      d.stage='review'
      record(d,cmd,ctx,{report:d.report})
      return
    }
    case 'design.review':
      may(actor,'reviewer')
      independent(d,actor)
      require(d.stage==='review' && ['accept','return'].includes(cmd.decision),'A simulation must precede review.')
      if(['high','formal'].includes(d.level))require(cmd.report===hash(d.report),'Review must bind verification evidence.')
      require(note(cmd.note),'Explain the review decision.')
      const reviewed=advance(d.changeCase,ctx,'review',cmd.note,cmd.decision)
      if (cmd.decision==='return') {
        d.changeCase=reviewed
        Object.assign(d,{stage:'draft',report:null,review:null})
      } else {
        require(hash(report(state,d,ctx))===hash(d.report),'Verification changed')
        d.changeCase=reviewed
        d.review={by:actor.id,controller:actor.controller,note:cmd.note,at:ctx.now,report:hash(d.report),command:ctx.id}
        d.packet=packet(d,ctx)
        d.stage='approval'
      }
      record(d,cmd,ctx,{note:cmd.note,decision:cmd.decision,packet:d.packet})
      return
    case 'design.approve':
    case 'design.activate': {
      may(actor,'publisher')
      require(actor.kind==='person','Publication requires a person')
      independent(d,actor)
      require(d.stage===(cmd.type==='design.approve'?'approval':'approved'),'Check the current approval stage.')
      const reviewer=ctx.actors.find(x=>x.id===d.review.by)
      may(reviewer,'reviewer')
      require(reviewer.controller===d.review.controller,'Reviewer changed')
      independent(d,reviewer)
      require(hash(report(state,d,ctx))===hash(d.report) && packet(d,ctx)===d.packet && d.packet===cmd.packet,
        'Signature must bind the exact reviewed packet.')
      require(d.firstParty || reviewer.controller!==actor.controller,'Publication requires a human independent of the reviewer.')
      if(cmd.type==='design.approve') {
        d.changeCase=advance(d.changeCase,ctx,'approve',cmd.packet)
        d.approval={by:actor.id,controller:actor.controller,packet:d.packet,at:ctx.now,command:ctx.id}
        d.stage='approved'
        record(d,cmd,ctx,{approval:d.approval})
      } else {
        require(d.approval.packet===cmd.packet && d.approval.by===actor.id && d.approval.controller===actor.controller,
          'Only the current signatory can activate this packet.')
        const activated=advance(d.changeCase,ctx,'activate',cmd.packet)
        require(activated.status==='completed','Pending change-case obligations')
        d.changeCase=activated
        const index=state.definitions.findIndex(x=>x.object===d.process)
        if(index<0) state.definitions.push(structuredClone(d.definition))
        else state.definitions[index]=structuredClone(d.definition)
        d.stage='active'
        const previous=state.releases.filter(x=>x.process===d.process).at(-1)
        const generation=previous?previous.generation+1:index<0?1:2
        state.releases.push({...(d.firstParty?{firstParty:true,assurance:'first-party'}:{}),process:d.process,generation,draftId:d.id,head:d.head,at:ctx.now,packet:cmd.packet})
        record(d,cmd,ctx,{packet:cmd.packet})
      }
      return
    }
    default: throw new Error('Unknown designer command')
  }
}
