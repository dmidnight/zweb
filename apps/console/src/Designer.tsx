import { useState } from 'react'
import { ArrowLeft, ArrowRight, Check, GitBranch, Plus, Play, FileCheck2, Download, Sparkles, UserRound, Lock, PenLine, RotateCcw, Workflow, CheckCircle2 } from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import {compile,diff,checkRequest,type Definition,type Draft as Branch,type DesignerState} from '../../../packages/designer/index.ts'
import ProcessEditor from './ProcessEditor'
import {errorMessage} from './errors'
import './designer.css'

type Change={id:string,field:string,before:unknown,after:unknown}
type Actor={id:string,name:string,controller:string,roles:string[],kind:string}
type StudioProps={
  state:{
    realm:string,now:string,actor:Actor,actors:Actor[],live:boolean,ollamaEnabled?:boolean
    assurance?:Record<string,unknown>,dispatch?:{routes:{kind:string}[]}
    governance:{version:number,roster:number,epochs:Record<string,number>,charter:Record<string,unknown>}
    designer:DesignerState
  }
  send:(cmd:{type:string}&Record<string,unknown>)=>Promise<unknown>
  navigate:(page:string,id?:string)=>void
}
type ControlProps=Pick<StudioProps,'state'|'send'>&{
  role:string,children:React.ReactNode,exclude?:string[],required?:string
}

const pretty=(s:string)=>s.replaceAll('-',' ').replace(/^./,c=>c.toUpperCase())
const digest=(s:string)=>s?.slice(7,19)
const id=()=> 'd-'+crypto.randomUUID()
function historyEntry(item:Record<string,unknown>){
  const {revision,at,by,type,note,head}=item
  if(typeof revision!=='number'||typeof at!=='string'||typeof by!=='string'||typeof type!=='string')
    throw new Error('Invalid change history entry')
  return {revision,at,by,type,note:typeof note==='string'?note:undefined,head:typeof head==='string'?head:undefined}
}

const roles=['designer','reviewer','publisher']
function asText(value:unknown) {
  if (value===null) return 'None'
  if (Array.isArray(value)) return value.join(', ')||'None'
  if (typeof value==='object') return JSON.stringify(value)
  return String(value)
}
function Delta({changes}:{changes:Change[]}) {
  return changes.length?<div className="ds-delta">{changes.map((c,i)=><div key={i}>
    <b>{pretty(c.id)} · {c.field}</b><div><del>{asText(c.before)}</del><ArrowRight size={14}/><span>{asText(c.after)}</span></div>
  </div>)}</div>:<p className="muted">No changes.</p>
}
function exportJson(item:object) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(item,null,2)],{type:'application/json'}))
  const a=document.createElement('a')
  a.href=url;a.download='process' in item&&'id' in item&&item.process&&item.id?item.process+'-'+item.id+'.json':'checker-request.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

export default function Designer(props:StudioProps) {
  const {state,send,navigate}=props
  const {definitions,drafts,releases}=state.designer
  const route=location.hash.split('/')[2]
  const draft=drafts.find(v=>v.id===route)
  const [creating,setCreating]=useState(false)
  const [process,setProcess]=useState('')
  const [objective,setObjective]=useState('')
  const [name,setName]=useState('')
  const [firstParty,setFirstParty]=useState(false)
  const [level,setLevel]=useState('standard')
  const [working,setWorking]=useState(false)
  const [error,setError]=useState('')
  const selected=definitions.find(x=>x.object===process)
  async function run(fn:()=>Promise<unknown>) {
    setWorking(true);setError('')
    try {await fn()} catch(e) {setError(errorMessage(e))} finally {setWorking(false)}
  }
  function start(base='') {
    setFirstParty(!!releases.find(r=>r.process===base)?.firstParty);setProcess(base);setName(base?pretty(base)+' revision':'');setLevel('standard');setObjective('');setCreating(true);setError('')
  }
  async function create() {
    const draftId=id()
    const definition={profile:'process/1',object:process,objective,actions:[
      {id:'submit',role:'applicant',kind:'person',requires:[],independentOf:[],evidence:['application']},
      {id:'review',role:'reviewer',kind:'person',requires:['submit'],independentOf:['submit'],evidence:['review-record']}]}
    if(firstParty)definition.actions=[{id:'record',role:'member',kind:'person',requires:[],independentOf:[],evidence:['note']}]
    await send({type:'design.draft',draftId,process,firstParty,name:name.trim()||pretty(process),level,...(!selected?{definition}:{})})
    setCreating(false);navigate('designer',draftId)
  }
  if (draft) return <Draft key={draft.id+'-'+draft.revision} {...props} draft={draft}/>
  return <div className="ds-page stack">
    <div className="page-head"><div><div className="eyebrow">Definitions &amp; revisions</div><h1>Process studio</h1></div>
      <button className="btn primary" onClick={()=>start()}><Plus size={16}/> New process</button>
    </div>
    {state.live&&state.designer.selfManagedOwner===state.actor.id&&!drafts.length&&<div className="card ds-box">For reversible internal notes, choose New process and enable first-party approval. Other work requires independent review and publication.</div>}
    {state.live&&!state.designer.selfManagedOwner&&!drafts.length&&<div className="card ds-box">A designer drafts a process. A separate reviewer checks it and a third member with publication rights signs the reviewed version. Invite those members before submitting for review.</div>}
    {creating&&<form className="card ds-box stack" onSubmit={e=>{e.preventDefault();run(create)}}>
      <div className="ds-top"><h2>{selected?'Branch from '+pretty(process):'Create a process'}</h2>
        <button type="button" className="btn small" onClick={()=>setCreating(false)}>Cancel</button></div>
      <div className="ds-grid">
        <label>Process ID<input value={process} required pattern="[a-z][a-z0-9\-]{0,62}" onChange={e=>setProcess(e.target.value)} placeholder="travel-request" /></label>
        <label>Branch name<input value={name} maxLength={100} onChange={e=>setName(e.target.value)} placeholder="First revision"/></label>
        <label>Verification level<select disabled={firstParty} value={level} onChange={e=>setLevel(e.target.value)}>{['standard','enhanced','high','formal'].map(l=><option key={l} value={l}>{pretty(l)}{!state.assurance&&l!=='standard'?' · unavailable':''}</option>)}</select></label>
      </div>
      {selected?<div className="muted">{selected.objective}</div>:<label>Objective<textarea value={objective} required maxLength={2000} onChange={e=>setObjective(e.target.value)} placeholder="What should this process achieve?"/></label>}
      {state.designer.selfManagedOwner===state.actor.id&&!selected&&<label className="row">
        <input type="checkbox" checked={firstParty} onChange={e=>{setFirstParty(e.target.checked);if(e.target.checked)setLevel('standard');if(e.target.checked&&!process)setProcess('notes-')}}/>First-party approval for reversible internal notes only
      </label>}
      {firstParty&&<p className="ds-warning">Owner review and signature. Use a notes- ID, human member steps and note evidence. No external effects or links. This mode stays fixed for this process.</p>}
      {!state.assurance&&level!=='standard'&&<p className="ds-warning">You can draft this process, but the local verifier cannot approve this level. Publication will be blocked.</p>}
      {error&&<div role="alert" className="ds-warning">{error}</div>}
      <Controls state={state} send={send} role="designer"><button disabled={working} className="btn primary">Create draft <ArrowRight size={15}/></button></Controls>
    </form>}
    <section className="ds-section"><div className="ds-top"><h2>Published processes</h2><span className="badge">{definitions.length}</span></div>
      <div className="ds-definitions">{definitions.map(definition=>{
        const history=releases.filter(v=>v.process===definition.object)
        return <article className="ds-box card" key={definition.object}>
          <div className="ds-top"><div className="row"><Workflow size={17}/><h3>{pretty(definition.object)}</h3></div><small>v{history.at(-1)?.generation??1}</small></div>
          <p className="muted">{definition.objective}</p>
          <div className="ds-top"><small>{definition.actions.length} actions {history.at(-1)?.firstParty?' · First-party approval':''}</small>
            <button className="btn small" onClick={()=>{start(definition.object);window.scrollTo(0,0)}}><GitBranch size={14}/> Revise</button>
          </div></article>
      })}</div>
    </section>
    <section className="ds-section"><div className="ds-top"><h2>Change cases</h2><span className="badge">{drafts.length}</span></div>
      <div className="card">
        {!drafts.length&&<div className="ds-box muted">Revise a published process or create a new one. Each change goes through simulation, review and sign-off.</div>}
        {[...drafts].reverse().map(d=><button key={d.id} className="ds-item" onClick={()=>navigate('designer',d.id)}>
          <GitBranch size={15}/><div><b>{d.name}</b><small>{pretty(d.process)} · revision {d.versions.length}</small></div>
          <span className="badge">{pretty(d.stage)}</span><ArrowRight size={15}/></button>)}
      </div>
    </section>
  </div>
}

function Controls({state,send,role,children,exclude=[],required}:ControlProps) {
  const [error,setError]=useState('')
  const allowed=state.actors.filter(a=>a.roles.includes(role)&&!exclude.includes(a.controller)&&(!required||required===a.id)&&(role==='designer'||a.kind==='person'))
  if(allowed.some(x=>x.id===state.actor.id)) return <div className="row ds-controls">{children}</div>
  return <div className="row ds-controls"><span className="muted">Requires {role} access.</span>
    {state.live&&allowed.length>0&&<span>Waiting for {allowed.map((a:{name:string})=>a.name).join(', ')}</span>}
    {!state.live&&allowed.map(a=><button type="button" className="btn small" key={a.id} onClick={()=>send({type:'session.select',actorId:a.id}).catch((e:unknown)=>setError(errorMessage(e)))}><UserRound size={14}/> Switch to {a.name}</button>)}
    {!allowed.length&&<span>No eligible actor</span>}
    {error&&<div role="alert">{error}</div>}</div>
}

function Draft({state,send,navigate,draft:d}:StudioProps & {draft:Branch}){
  const history=d.history.map(historyEntry)
  const [value,setValue]=useState(d.definition)
  const [checks,setChecks]=useState('')
  const [reason,setReason]=useState('')
  const [note,setNote]=useState('')
  const [error,setError]=useState('')
  const [version,setVersion]=useState(d.head)
  const [busy,setBusy]=useState(false)
  const [prompt,setPrompt]=useState('')
  const [merge,setMerge]=useState('')
  const [resolved,setResolved]=useState(false)
  const [withdraw,setWithdraw]=useState('')
  const [proposal,setProposal]=useState<{definition:Definition,rationale:string,basedOn:string}|null>(null)
  const [editing,setEditing]=useState(d.stage==='draft')
  const selected=d.versions.find(v=>v.digest===version)
  const latest=version===d.head
  const actorCanEdit=state.actor.roles.includes('designer')
  const closed=['active','withdrawn'].includes(d.stage)
  const editable=latest&&editing&&actorCanEdit&&!closed
  const siblings=state.designer.drafts.filter(b=>b.id!==d.id && b.process===d.process)
  const other=siblings.find(b=>b.head===merge)
  const dirty=!!merge||JSON.stringify(value)!==JSON.stringify(d.definition)
  const update=(v:Definition)=>{setValue(v);setResolved(false)}
  const baseline=state.designer.definitions.find(p=>p.object===d.process)
  const participants=(actorId:string)=>state.actors.find(x=>x.id===actorId)?.name??
    (actorId==='internal:revision'?'Revision service':actorId==='internal:compiler'?'Publication service':actorId)
  const action=(type:string,data:Record<string,unknown>={})=>send({type:'design.'+type,draftId:d.id,revision:d.revision,...data})
  async function run(fn:()=>Promise<unknown>){
    setError('');setBusy(true)
    try {await fn()} catch(e){setError(errorMessage(e))}finally {setBusy(false)}
  }
  function offlineReview(){
    const baseline:Definition=compile(value)
    const ids=baseline.actions.map(a=>a.id)
    let n=1
    while(ids.includes('independent-review-'+n)) n++
    const requires=ids.filter((action:string)=>!baseline.actions.some(a=>a.requires.includes(action)))
    const review:Definition["actions"][number]={id:'independent-review-'+n,role:'reviewer',kind:'person',requires,
      independentOf:ids,evidence:['independent-verdict']}
    const definition:Definition=compile({...baseline,actions:[...baseline.actions,review]})
    setProposal({definition,rationale:'Require an independent person to review all prior milestones before completion. Earlier external effects retain their original timing.',basedOn:JSON.stringify(value)})
  }
  async function suggest(){
    setProposal(null)
    const response=await fetch('/api/suggest',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({definition:value,prompt}),signal:AbortSignal.timeout(90000)})
    if(!response.ok) throw new Error((await response.json().catch(()=>({}))).error||'Local suggestion service unavailable.')
    const data=await response.json()
    const definition:Definition=compile(data.definition)
    if(definition.object!==d.process) throw new Error('The proposed process ID must match the original.')
    setProposal({definition,rationale:String(data.rationale||prompt),basedOn:JSON.stringify(value)})
  }
  async function exportRequest(){
    const g=state.governance
    const policy=hash({version:g.version,roster:g.roster,epochs:g.epochs,people:state.actors,charter:g.charter})
    const actors=[...state.actors,
      {id:'internal:revision',kind:'agent',controller:'internal:revision',roles:['designer']},
      {id:'internal:compiler',kind:'system',controller:'internal:compiler',roles:['compiler','runner','registry']}]
    const request=checkRequest(state.designer,d,{state,actor:state.actor,actors,hash,policy,assurance:state.assurance,realm:state.realm,now:state.now})
    if(!request)throw Error('No checker request available for this draft.')
    exportJson(request)
  }
  async function fork(){
    const draftId=id()
    await send({type:'design.draft',draftId,process:d.process,name:d.name.slice(0,80)+' · branch '+(state.designer.drafts.length+1),from:{draftId:d.id,version}})
    navigate('designer',draftId)
  }
  if(!latest&&!selected)return <p role="alert">Saved revision unavailable. Reopen this draft.</p>
  const revision=selected?.definition??d.definition
  const pipeline=['draft','review','approval','approved','active']
  const index=pipeline.indexOf(d.stage)
  return <div className="ds-page stack">
    <div><button className="ds-back" onClick={()=>navigate('designer')}><ArrowLeft size={14}/> Process studio</button></div>
    <div className="page-head"><div><div className="eyebrow">{pretty(d.process)} · {d.level}</div><h1>{d.name}</h1></div>
      <div className="row ds-controls"><button className="btn" onClick={()=>exportJson(d)}><Download size={15}/> Export</button>
      <button className="btn" disabled={dirty||busy||!actorCanEdit} title="A designer can fork a saved revision" onClick={()=>run(fork)}><GitBranch size={15}/> Fork</button></div>
    </div>
    <div className="ds-pipeline" aria-label="Publication progress">{['Draft','Review','Approval','Signed','Active'].map((v,i)=><span key={v} className={i<=index?'done':''} aria-current={index===i?'step':undefined}><i>{i<index?<Check size={12}/>:i+1}</i>{v}</span>)}</div>
    <section className="card ds-box stack">
      <div className="ds-top"><div className="row"><h2>{dirty?'Unsaved edits':'Process definition'}</h2></div>
        <select aria-label="View saved revision" disabled={dirty} value={version} onChange={e=>setVersion(e.target.value)}>
          {d.versions.map((v,i)=><option key={v.digest} value={v.digest}>Revision {i+1} · {participants('by' in v&&typeof v.by==='string'?v.by:'Unknown author')}</option>)}
        </select></div>
      {!latest&&<div className="ds-warning">Historical revision. Fork this version to edit it.</div>}
      {d.changeCase.returned&&<div className="ds-warning">Returned for changes · {d.changeCase.returned.evidence}</div>}
      {closed&&d.stage==='withdrawn'&&<div className="ds-warning">Withdrawn · {history.at(-1)?.note}</div>}
      {editable&&siblings.length>0&&<details className="ds-assist" open={!!merge||undefined}>
        <summary><GitBranch size={15}/> Merge another branch</summary>
        <div className="stack">
          <label>Second parent<select value={merge} onChange={e=>{setMerge(e.target.value);setResolved(false)}}>
            <option value="">Select a branch</option>
            {siblings.map(s=><option value={s.head} key={s.id}>{s.name} · {digest(s.head)}</option>)}
          </select></label>
          {merge&&!other&&<div className="ds-warning">The selected branch changed. Select its current revision.</div>}
          {other&&<>
            <div>Use the editor below to combine changes. Saving records both parents.</div>
            <div className="row ds-controls">
              <button className="btn small" onClick={()=>update(d.definition)}>Use this branch</button>
              <button className="btn small" onClick={()=>update(other.definition)}>Use second parent</button>
            </div>
            <div><b>Changes from this branch</b><Delta changes={diff(d.definition,value)}/></div>
            <div><b>Changes from second parent</b><Delta changes={diff(other.definition,value)}/></div>
            <label className="ds-resolve"><input type="checkbox" checked={resolved} onChange={e=>setResolved(e.target.checked)}/> I resolved the differences between both parents.</label>
          </>}
        </div>
      </details>}
      {d.firstParty&&<p className="ds-warning">First-party approval · Reversible internal notes. The founding owner reviews and signs.</p>}
      {state.assurance&&d.level!=='standard'&&d.stage==='draft'&&!dirty&&<div className="stack">
        <button className="btn" onClick={()=>run(exportRequest)}>Export checker request</button>
        <label>Signed checker results (JSON array)<textarea value={checks} onChange={e=>setChecks(e.target.value)}/></label>
      </div>}
      <ProcessEditor firstParty={d.firstParty} effects={d.firstParty?[]:state.dispatch?.routes?.map(r=>r.kind)} live={state.live} key={version} value={latest?value:revision} actors={state.actors} onChange={update} readOnly={!editable}/>
      {editable&&!d.firstParty&&(!state.live||d.process!=='process-change'||state.ollamaEnabled)&&<details className="ds-assist"><summary><Sparkles size={15}/> Drafting assistant</summary>
        <div className="stack">
          {d.process!=='process-change'&&<div className="row ds-controls">
            <button className="btn small" disabled={busy||value.actions.length>=48} onClick={()=>run(async()=>offlineReview())}>Preview independent review</button>
            <small>Offline template</small>
          </div>}
          {(!state.live||state.ollamaEnabled)&&!new URLSearchParams(location.search).has('sandbox')&&<><label>Instructions for Ollama<textarea aria-label="Drafting instructions" value={prompt} onChange={e=>setPrompt(e.target.value)} placeholder="Require independent review before approval…"/></label>
          <div><button className="btn" disabled={!prompt.trim()||busy} onClick={()=>run(suggest)}>{busy?'Working…':'Preview suggestion'}</button></div></>}
          {proposal&& <><p>{proposal.rationale}</p><Delta changes={diff(value,proposal.definition)}/><div>
            <button className="btn" disabled={proposal.basedOn!==JSON.stringify(value)} onClick={()=>{update(proposal.definition);setReason(proposal.rationale.slice(0,1000));setProposal(null)}}>Apply to editor</button></div></>}
        </div></details>}
      {error&&<div role="alert" className="ds-warning">{error}</div>}
      {latest&&dirty&&<label>Reason for revision<textarea rows={2} maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)}/></label>}
      {latest&&(dirty||d.stage==='draft'||d.stage==='active')&&<Controls state={state} send={send} role={roles[0]}>
        {dirty?<><button className="btn primary" disabled={busy||!reason.trim()||!!merge&&(!other||!resolved)} onClick={()=>run(()=>action(other?'merge':'save',{definition:value,reason,...(other?{from:{draftId:other.id,version:merge},resolved}:{})}))}>{other?'Save merge':'Save revision'}</button>
          <button className="btn" onClick={()=>{update(d.definition);setReason('');setMerge('')}}><RotateCcw size={14}/> Discard edits</button></>:
          d.stage==='draft'?<button className="btn primary" disabled={busy||!!d.changeCase.returned} onClick={()=>run(()=>action('simulate',checks?{checks:JSON.parse(checks)}:{}))}><Play size={14}/> Simulate & submit for review</button>:
          <span className="muted">Published · fork to propose another revision.</span>}
      </Controls>}
      {latest&&!dirty&&actorCanEdit&&index>0&&index<4&&<Controls state={state} role="designer" send={send}>
        <button className="btn small" onClick={()=>setEditing(!editing)}><PenLine size={14}/> {editing?'Stop editing':'Revise this draft'}</button>
        <small>Saving a new revision clears the current review and approval.</small>
      </Controls>}
    </section>
    {latest&&!dirty&&d.report&&<section className="card ds-box stack">
      <div className="ds-top"><h2>Verification</h2><span className="badge">Verification · {d.level}</span></div>
      {d.report.bundle.trace.map(r=><div key={r.action} className="ds-check">
        <CheckCircle2 size={16}/><b>{pretty(r.action)}</b><span>{participants(r.actor)}</span><small>{r.denied.length} refusal checks</small></div>)}
      <details><summary>Signed review inputs</summary><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify({manifest:d.report.manifest,checks:d.report.checks},null,2)}</pre></details>
      <small>Dry run only. The simulation uses temporary evidence and produces no external effects.</small>
      <details><summary>Scenario coverage</summary>
        <div className="stack">{d.report.bundle.trace.map(r=><div key={r.action}>
          <b>{pretty(r.action)}</b><p>Accepted · {['completion',...r.scenarios].join(', ')}</p>
          <p className="muted">Refused · {r.denied.join(', ')}</p>
        </div>)}</div>
      </details>
      <details><summary>Compare with previous run</summary>
        <div className="stack">{Array.isArray(d.report.bundle.previous)?
          d.report.bundle.previous.map(r=><div key={r.action} className="ds-check"><CheckCircle2 size={16}/><b>{pretty(r.action)}</b><span>{participants(r.actor)}</span><small>{r.denied.length} refusal checks</small></div>):
          <p>{d.report.bundle.previous?.blocked||'First publication. No baseline is available.'}</p>}</div>
      </details>
      <details><summary>Changes from published process</summary><Delta changes={d.report.bundle.changes}/></details>
      {d.stage==='review'&&<><label>Review findings<textarea value={note} maxLength={1000} onChange={e=>setNote(e.target.value)}/></label>
        <Controls role={roles[1]} state={state} send={send} required={d.firstParty?state.designer.selfManagedOwner:undefined} exclude={d.firstParty?[]:d.authors}>
          <button className="btn primary" disabled={busy||!note.trim()} onClick={()=>run(()=>action('review',{report:hash(d.report),decision:'accept',note}))}><Check size={16}/> Accept review</button>
          <button className="btn" disabled={busy||!note.trim()} onClick={()=>run(()=>action('review',{report:hash(d.report),decision:'return',note}))}>Return for changes</button>
        </Controls></>}
      {d.review&&<div><b>{participants(d.review.by)} reviewed this revision</b><p>{d.review.note}</p></div>}
      {d.packet&&<div className="ds-packet"><small>Approval packet</small><code>{d.packet}</code>
        {d.approval&&<p>Signed by {participants(d.approval.by)} · {d.approval.at}</p>}</div>}
      {d.stage==='approval'&&<Controls role={roles[2]} required={d.firstParty?state.designer.selfManagedOwner:undefined} state={state} send={send} exclude={d.firstParty?[]:[...d.authors,d.review.controller]}>
        <button disabled={busy} className="btn primary" onClick={()=>run(()=>action('approve',{packet:d.packet}))}><FileCheck2 size={16}/> Sign reviewed packet</button></Controls>}
      {d.stage==='approved'&&<Controls role={roles[2]} required={d.approval.by} state={state} send={send} exclude={d.firstParty?[]:[...d.authors,d.review.controller]}>
        <button disabled={busy} className="btn primary" onClick={()=>run(()=>action('activate',{packet:d.packet}))}><Lock size={15}/> Activate for new cases</button></Controls>}
      {d.stage==='active'&&<span>Existing cases keep their original process version.</span>}
    </section>}
    {latest&&!closed&&!dirty&&actorCanEdit&&d.authors.includes(state.actor.controller)&&<details className="card ds-box"><summary>Withdraw this branch</summary>
      <div className="stack"><label>Reason for withdrawal<textarea value={withdraw} maxLength={1000} onChange={e=>setWithdraw(e.target.value)}/></label>
        <div><button className="btn danger" disabled={busy||!withdraw.trim()} onClick={()=>run(()=>action('withdraw',{reason:withdraw}))}>Withdraw and preserve history</button></div>
      </div></details>}
    {!d.report&&baseline&&!closed&&<details className="ds-box card"><summary>Changes from published process</summary><Delta changes={diff(baseline,latest?value:revision)}/></details>}
    <section className="card ds-box stack"><h2>Change history</h2>
      <details><summary>Governing process · {digest(d.changeCase.lock)}</summary>
        <div className="stack">{d.changeCase.history.map(e=><div className="ds-log" key={e.id}>
          <b>{pretty(e.action)} · {participants(e.actor)}</b><small>{e.outcome} · {e.at}</small>
          <p>{e.evidence}</p></div>)}</div>
      </details>
      {history.reverse().map(entry=><div key={entry.revision} className="ds-log">
        <b>{entry.type.slice(7)} · {participants(entry.by)}</b><small>{entry.at} {entry.head&&'· '+digest(entry.head)}</small>
        {entry.note&&<p>{entry.note}</p>}</div>)}</section>
  </div>
}

