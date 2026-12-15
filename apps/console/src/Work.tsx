import {useState,type FormEvent} from 'react'
import { Plus, Play, Pause, ChevronRight, CheckCircle2, X, Clock3, ShieldCheck, Target, CircleDashed } from 'lucide-react'
import './work.css'

const money=(c:number)=>new Intl.NumberFormat('en-US',{currency:'USD',style:'currency'}).format(c/100)
const cents=(s:string)=>Math.round(Number(s)*100)
const time=(s:string)=>new Date(s).toLocaleString()
const labels={ready:'Ready',running:'In progress',blocked:'Waiting',review:'In review',accepted:'Verified',uncertain:'Reconcile',disputed:'Disputed'}

type Actor={id:string,name:string,kind:string,controller:string,roles:string[],scope?:unknown,provider?:string}
import type {Quota,Task,Mission,WorkState as MissionState} from '../../../packages/work/types.ts'
type Command={type:string,[field:string]:unknown}

type Session={actor:Actor,actors:Actor[],now:string,live:boolean}
type Controls={send:(cmd:Command)=>Promise<{work:MissionState}>,navigate:(page:string,id:string)=>void}
type Panel=''|'propose'|'note'|'observe'|'quota'|'create'
type Field={label:string,name:string,placeholder?:string,amount?:boolean,max?:number,initial?:number|string,long?:boolean}

function Input({label,name,placeholder='',amount=false,max=10000000000,initial='',long=false}:Field){
  return <label>{label}
    {long?<textarea required rows={3} maxLength={2000} name={name} placeholder={placeholder}/>:
      <input required name={name} defaultValue={initial} placeholder={placeholder}
        {...(amount?{type:'number',min:0,max,step:'0.01'}:{maxLength:2000})}/>}
  </label>
}

export default function Work({state,send,navigate}:Controls & {state:Session & {work:MissionState}}){
  const {actor,actors,now}=state
  const missions=state.work.missions
  const m=missions.find(v=>v.id===location.hash.split('/')[2])??missions[0]
  return <Workspace key={m?.id} live={state.live} quotas={state.work.quotas??[]} {...{actor,actors,now,m,missions,send,navigate}}/>
}

function Workspace({live,quotas,actor,actors,now,m,missions,send,navigate}:Controls & Session & {m?:Mission,missions:Mission[],quotas:Quota[]}){
  const [tab,setTab]=useState('Tasks')
  const [panel,setPanel]=useState<Panel>('')
  const [chosen,setChosen]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const tasks=m?.tasks??[]
  const selected=tasks.find(t=>t.id===chosen)??tasks.find(t=>t.status==='ready')??tasks[0]
  const done=tasks.filter(t=>t.status==='accepted').length
  const workers=actors.filter((a):a is Actor & {provider:string}=>a.kind!=='person'&&!!a.scope&&!!a.provider)
  const providers=[...new Set<string>([...workers,...quotas].map(a=>a.provider))]
  const [account,setAccount]=useState('')
  const quota=quotas.find(q=>q.provider===account)
  const active=m?.status==='active'
  const available=m?m.budget-m.spent-m.reserved:0
  const owner=actor.kind==='person'&&actor.roles.includes('owner')
  const analyst=owner||actor.roles.includes('analyst')
  const name=(id:string)=>actors.find(a=>a.id===id)?.name??id
  const open=(p:Panel)=>{setPanel(p);setError('')}
  async function dispatch(cmd:Command) {
    if(busy)return
    setBusy(true)
    setError('')
    try {
      const scoped=!['session.select','work.create'].includes(cmd.type)
      if(scoped&&!m)throw Error('Select a mission first.')
      const result=await send(scoped?{missionId:m?.id,...cmd}:cmd)
      if(cmd.type==='work.create')navigate('work',result.work.missions[0].id)
      if(cmd.type!=='session.select')open('')
    }catch(e){setError(e instanceof Error?e.message:'Could not record work.')}
    finally{setBusy(false)}
  }
  const changeActor=(allowed:(candidate:Actor)=>boolean)=> {
    const options=actors.filter(allowed)
    if(live)return <span className="muted">{options.length?'Waiting for '+options.map(a=>a.name).join(', '):'No eligible member. Ask an owner to assign the required role.'}</span>
    return options.length?<div className="wk-switch"><span>Continue as</span>{options.map(a=>
      <button className="btn small" key={a.id} disabled={busy}
        onClick={()=>dispatch({type:'session.select',actorId:a.id})}>{a.name} <ChevronRight size={13}/></button>)}</div>:
      <span className="muted">No eligible participant available.</span>
  }
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const data=new FormData(e.currentTarget)
    const values=Object.fromEntries(data) as Record<string,string>
    const cmd:Command={...values,type:'work.'+panel}
    if(panel==='create')cmd.budget=cents(values.budget)
    if(panel==='quota'){
      cmd.budget=cents(values.budget)
      cmd.calls=Number(values.calls)
      cmd.workers=data.getAll('workers')
    }
    if(panel==='propose'){
      if(values.automation)cmd.automation=true
      cmd.requires=data.getAll('requires')
      cmd.sources=data.getAll('sources')
      cmd.cap=cents(values.cap)
    }
    dispatch(cmd)
  }

  function action(t:Task){
    const last=t.results.at(-1)
    const exp=t.lease&&Date.parse(t.lease.until)<=Date.parse(now)
    const claim={taskId:t.id,fence:t.fence}
    function report(e:FormEvent<HTMLFormElement>,kind:string){
      e.preventDefault()
      const form=new FormData(e.currentTarget)
      const input=Object.fromEntries(form)
      const cmd:Command={...claim,...input,type:'work.'+kind}
      if(kind==='review'){if(!last)return;cmd.digest=last.digest}
      else {if(!t.lease)return;cmd.cost=cents(String(input.cost)); cmd.leaseId=t.lease.id}
      dispatch(cmd)
    }
    if(t.status==='uncertain'||exp)return <>
      <p className="wk-alert">The lease is closed. Funds remain reserved until the owner confirms the final charge.</p>
      {owner?<form className="wk-form" onSubmit={e=>report(e,'reconcile')}>
        <Input name="cost" label="Confirmed cost (USD)" max={t.cap/100} amount/>
        <Input name="evidence" label="Settlement receipt"/>
        <button className="btn primary" disabled={busy}>Reconcile and reopen</button>
      </form>:changeActor(a=>a.roles.includes('owner')&&a.kind==='person')}
    </>
    if(!active) return <p className="muted">Resume this mission to continue.</p>
    if(t.status==='disputed'){
      const finding=t.disputes?.at(-1)
      if(!finding||!last)return <p>Missing dispute evidence.</p>
      return <><p className="wk-alert">Approval suspended. An independent person must resolve this disagreement.</p>
        {(owner||actor.roles.includes('reviewer'))&&![last.lease.controller,finding.controller].includes(actor.controller)&&
          <form className="wk-form" onSubmit={e=>{
            e.preventDefault()
            dispatch({...Object.fromEntries(new FormData(e.currentTarget)),...claim,type:'work.resolve',disputeId:finding.id})
          }}>
          <Input name="evidence" label="Resolution and supporting evidence" long/>
          <label>Next action<select name="verdict"><option value="return">Require a new attempt</option><option value="review">Require another review</option></select></label>
          <button className="btn primary" disabled={busy}>Record resolution</button></form>}</>
    }
    if(t.status==='blocked')return <p className="muted">Waiting for prerequisite reviews.</p>
    if(t.status==='ready'){
      if(t.cap>available)return <p className="wk-alert">Insufficient unreserved budget.</p>
      if(!actor.roles.includes(t.role))return changeActor(a=>a.roles.includes(t.role))
      return <button className="btn primary" disabled={busy} onClick={()=>dispatch({type:'work.claim',...claim})}>
        Claim and reserve {money(t.cap)}</button>
    }
    if(t.status==='running'&&t.lease) return <>
      <p className="wk-line"><Clock3 size={15}/> {name(t.lease.actor)} · expires {time(t.lease.until)}</p>
      {t.lease.actor===actor.id?<form className="wk-form" onSubmit={e=>report(e,'submit')}>
        <Input name="body" label="Result" long/>
        <Input name="evidence" label="Supporting evidence" placeholder="Artifact reference or test output"/>
        <Input name="cost" label="Actual cost (USD)" amount max={t.cap/100}/>
        <button className="btn primary" disabled={busy}>Submit for review</button>
      </form>:changeActor(a=>a.id===t.lease?.actor)}
    </>
    if(t.status==='review'&&last){
      const eligible=(a:Actor)=>a.roles.includes('reviewer')&&!!a.controller&&a.controller!==last.lease.controller&&a.id!==last.actor
      return eligible(actor)?<form className="wk-form" onSubmit={e=>report(e,'review')}>
        <Input name="evidence" label="Independent findings" long placeholder="What did you check?"/>
        <label>Verdict<select name="verdict" required defaultValue=""><option disabled value="">Choose verdict</option>
          <option value="accept">Accept result</option><option value="return">Return for another attempt</option></select></label>
        <button className="btn primary" disabled={busy}>Record review</button>
      </form>:changeActor(eligible)
    }
    const review=t.reviews.at(-1)
    if(!review)return <p>Missing review evidence.</p>
    return <p className="wk-line"><ShieldCheck size={17}/> Accepted by {name(review.actor)}</p>
  }

  const titles={create:'New mission',propose:'Propose work',note:'Add context',observe:'Measure outcome',quota:'Set provider quota'}
  return <div className="wk stack">
    <header className="page-head"><h1>Work</h1>
      {owner?<button className="btn primary" onClick={()=>open('create')}><Plus size={16}/> New mission</button>:
        changeActor(a=>a.kind==='person'&&a.roles.includes('owner'))}
    </header>
    {!m&&!panel&&<section className="card wk-card"><h2>No missions yet</h2>
      <p>{owner?'Create a mission to define an objective, choose how to measure it and set a budget.':'An owner can create your first mission.'}</p></section>}
    {m&&<><section className="card wk-card">
      <div className="wk-row">
        <div className="wk-line"><Target color="#087768" size={21}/><select className="wk-title" aria-label="Mission" value={m.id} onChange={e=>navigate('work',e.target.value)}>
          {missions.map(v=><option key={v.id} value={v.id}>{v.title}</option>)}</select></div>
        <div className="wk-line"><span className="badge">{active?'Active':'Paused'}</span>
          {owner&&<button className="btn small" disabled={busy} onClick={()=>dispatch({type:active?'work.pause':'work.resume'})}>
            {active?<Pause size={13}/>:<Play size={13}/>} {active?'Pause':'Resume'}</button>}</div>
      </div>
      <p>{m.objective}</p><p className="muted">{m.metric}</p>
      <div className="wk-metrics">
        {[['Verified tasks',done+' / '+m.tasks.length],['Budget',money(m.budget)],['Reserved',money(m.reserved)],['Spent',money(m.spent)],['Available',money(available)]].map(([label,value])=>
          <div key={label}><span className="muted">{label}</span><strong>{value}</strong></div>)}
      </div>
      <div className="wk-bar"><div style={{width:m.spent/m.budget*100+'%'}}/><div style={{width:m.reserved/m.budget*100+'%'}}/></div>
    </section>
    <div className="wk-row">
      <div className="wk-tabs">{['Tasks','Memory','Outcomes',...(live&&owner?['Providers']:[])].map(v=><button key={v} aria-pressed={v===tab} onClick={()=>{setTab(v);open('')}}>{v}</button>)}</div>
      {tab==='Providers'&&providers.length>0&&<button className="btn" onClick={()=>{setAccount(providers[0]);open('quota')}}>Set provider quota</button>}
      {analyst?(['propose','note','observe'] as const).map((v,i)=>['Tasks','Memory','Outcomes'][i]===tab&&
        <button className="btn" disabled={!active&&v!=='note'} key={v} onClick={()=>open(v)}><Plus size={15}/>{titles[v]}</button>):
        <span className="muted">An owner or analyst can add work.</span>}
    </div>
    </>}
    {error&&<div role="alert" className="wk-alert">{error}</div>}
    {panel&&<form className="card wk-card wk-form" onSubmit={submit} key={panel}>
      <div className="wk-row"><h2>{titles[panel]}</h2><button className="btn small" type="button" aria-label="Close" onClick={()=>open('')}><X size={14}/></button></div>
      {(panel==='create'||panel==='propose')&&<Input label="Title" name="title"/>}
      {panel==='quota'&&<>
        <label>Provider account<select name="provider" value={account} onChange={e=>setAccount(e.target.value)}>{providers.map(p=><option key={p}>{p}</option>)}</select></label>
        <fieldset key={account} className="wk-form"><legend>Organization-wide limits</legend>
          <Input label="Cumulative budget (USD)" name="budget" amount initial={quota?quota.budget/100:''}/>
          <label>Maximum calls<input type="number" required min="0" step="1" name="calls" defaultValue={quota?.calls}/></label>
          {workers.filter(a=>a.provider===account).map(a=><label key={a.id}><input type="checkbox" name="workers" value={a.id} defaultChecked={quota?.workers.includes(a.id)}/>{a.name}</label>)}
        </fieldset>
        <p>Each claim consumes one call and reserves its cost ceiling. Removing a worker interrupts outstanding leases and requires reconciliation.</p>
      </>}
      {panel==='create'&&<>
        <Input label="Objective" name="objective"/><Input label="Metric and guardrail" name="metric"/>
        <Input label="Budget (USD)" name="budget" amount initial={live?'':'500'}/>
        {live&&<p className="muted">The budget tracks authorized costs. No funds move when you create a mission or claim work.</p>}
      </>}
      {panel==='propose'&&m&&<>
        {live&&owner&&<fieldset><legend>Worker access</legend><label><input type="checkbox" name="automation"/>Allow authorized workers to receive the objective, task, selected context and prerequisite results.</label></fieldset>}
        <Input label="Acceptance criteria"  name="criteria" long/>
        <label>Worker capability<select name="role">{['analyst','developer','runner'].filter(r=>!live||actors.some(a=>a.roles.includes(r))).map(r=><option key={r}>{r}</option>)}</select></label>
        <Input label="Maximum cost (USD)" name="cap" amount initial={live?'':'10'}/>
        {m.tasks.length>0&&<fieldset><legend>Prerequisites</legend>
          {m.tasks.map(t=><label key={t.id}><input type="checkbox" name="requires" value={t.id}/>{t.title}</label>)}</fieldset>}
        {m.memory.length>0&&<fieldset><legend>Context</legend>{m.memory.filter(n=>!n.supersededBy).map(n=>
          <label key={n.id}><input type="checkbox" name="sources" value={n.id}/>{n.body}</label>)}</fieldset>}
      </>}
      {panel==='note'&&m&&<>
        <label>Kind<select name="category"><option>observation</option><option>hypothesis</option>{owner&&<option>decision</option>}</select></label>
        {live&&owner&&<label>Context access<select name="audience"><option value="members">Members only</option><option value="workers">Members and assigned workers</option></select></label>}
        <Input label="Statement"  name="body" long/><Input label="Source" name="source"/>
        <label>Correct a previous entry<select name="replaces"><option value="">New entry</option>
          {m.memory.filter(n=>!n.supersededBy&&(owner||n.actor===actor.id)).map(n=><option key={n.id} value={n.id}>{n.body}</option>)}</select></label>
      </>}
      {panel==='observe'&&<>
        <Input label="Measured outcome" name="measurement" long/><Input label="Evidence" name="evidence"/>
        <label>Guardrail<select name="guardrail"><option>stable</option><option>improved</option><option>worse</option></select></label>
      </>}
      <button className="btn primary" disabled={busy}>Save</button>
    </form>}
    {m&&!panel&&tab==='Tasks'&&<div className="wk-layout">
      <section className="card wk-list">
        {m.tasks.map(t=><button key={t.id} aria-pressed={selected?.id===t.id} onClick={()=>{setChosen(t.id);setError('')}}>
          {t.status==='accepted'?<CheckCircle2 size={17}/>:<CircleDashed size={17}/>}
          <span><strong>{t.title}</strong><small>{t.role} · {money(t.cap)}</small></span><em>{labels[t.status]}</em>
        </button>)}
        {!selected&&<p className="wk-card muted">Propose a task to start this mission.</p>}
      </section>
      {selected&&<section className="card wk-card" key={selected.id+selected.status+selected.fence}>
        <div className="wk-row"><span className="eyebrow">{selected.role}</span><span className="badge">{labels[selected.status]}</span></div>
        <h2>{selected.title}</h2><p>{selected.criteria}</p>
        <p className="muted">{!live&&'Simulated work · '}{money(selected.cap)} maximum · 1 hour lease</p>
        {selected.requires.map(id=><p key={id}>Requires {m.tasks.find(t=>t.id===id)?.title}</p>)}
        {selected.sources.map(id=><p key={id}>Context · {m.memory.find(n=>n.id===id)?.body}</p>)}
        {selected.results.map(r=><div className="wk-record" key={r.id}>
          <strong>{name(r.actor)} · {money(r.cost)}</strong>
          <p>{r.body}</p><p>{r.evidence}</p><small>{r.digest}</small>
          {selected.reviews.filter(v=>v.digest===r.digest).map(v=><p key={v.id}>{name(v.actor)} · {v.advisory?'Advisory · ':''}{v.verdict} · {v.evidence}</p>)}
        </div>)}
        {selected.disputes?.map(d=><div className="wk-record" key={d.id}><strong>{name(d.actor)} · {d.independent?'Independent finding':'Shared controller'}</strong>
          <p>{d.reason}</p><p>{d.evidence}</p>{d.resolution&&<p>Resolution by {name(d.resolution.actor)} · {d.resolution.evidence}</p>}</div>)}
        {active&&['review','accepted'].includes(selected.status)&&(owner||actor.roles.includes('reviewer'))&&
          <details><summary>Dispute result</summary><form className="wk-form" onSubmit={e=>{
            e.preventDefault()
            const result=selected.results.at(-1)
            if(result)dispatch({...Object.fromEntries(new FormData(e.currentTarget)),type:'work.dispute',taskId:selected.id,digest:result.digest})
          }}>
            <Input name="reason" label="Reason"/><Input name="evidence" label="Contradictory evidence" long/>
            <button className="btn danger" disabled={busy}>Suspend approval and escalate</button>
          </form></details>}
        {selected.settlements.map(v=><p key={v.id}>Reconciled {money(v.cost)} · {v.evidence}</p>)}
        <div className="wk-actions">{action(selected)}</div>
      </section>}
    </div>}
    {m&&!panel&&tab==='Providers'&&owner&&<section className="card wk-card">
      <h2>Shared provider accounts</h2>
      {!workers.length&&<p className="muted">Register a worker with a provider account to authorize calls.</p>}
      {providers.map(p=>{
        const q=quotas.find(v=>v.provider===p)
        return <div className="wk-record" key={p}><strong>{p}</strong>
          {q?<><p>{q.used} / {q.calls} calls · {money(q.spent)} spent · {money(q.reserved)} reserved · {money(q.budget)} limit</p>
            <small>{q.workers.map(name).join(', ')||'No workers authorized'}</small></>:<p>Awaiting quota approval</p>}
        </div>
      })}
    </section>}
    {m&&!panel&&tab==='Memory'&&<section className="card wk-card">
      {m.memory.length===0&&<p className="muted">Record observations, hypotheses or decisions, then link them to a task.</p>}
      {m.memory.slice().reverse().map(n=><div className="wk-record" key={n.id}>
        <strong>{n.category} · {name(n.actor)}{n.untrusted?' · Unverified report':''}{live&&(n.audience==='workers'?' · Workers allowed':' · Members only')}</strong> · {time(n.at)}
        <p>{n.body}</p><small>{n.source}{n.supersededBy?' · Superseded':''}</small></div>)}
    </section>}
    {m&&!panel&&tab==='Outcomes'&&<section className="card wk-card">
      {!m.outcomes.length&&<p className="muted">Once all tasks are verified, record performance against the mission objective.</p>}
      {m.outcomes.slice().reverse().map(o=><div key={o.id} className="wk-record">
        <strong>{name(o.actor)} · {time(o.at)}</strong><p>{o.measurement}</p><p>{o.evidence}</p>
        <small>Guardrail {o.guardrail}{o.guardrail==='worse'?' · Review required':''}{o.stale?' · Evidence changed':''}</small></div>)}
    </section>}
  </div>
}
