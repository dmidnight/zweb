import { useEffect, useRef, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import {
  AlertTriangle, ArrowLeft, ArrowRight, Check, CheckCircle2, ChevronRight, Circle,
  CircleDot, Clock3, FileCheck2, Files, FolderOpen, GitBranch, Landmark, LockKeyhole,
  Package, Plus, Search, UserRound, X,
} from 'lucide-react'
import { available, permissions, project, type CaseItem as Item, type Effect, type Event as Entry } from '../../../packages/cases/index.ts'
import {firstParty} from '../../../packages/cases/links.ts'
import './cases.css'

type Actor = { id: string; name: string; kind: string; roles: string[]; controller: string }
type Action = { id: string; role: string; kind: string; requires: string[]; independentOf: string[]; evidence: string[]; effect?: string }
type Step = Action & { eligible: boolean; current: boolean; reason: string; outcomes: string[]; support: string[] }
type Definition = { object: string; objective: string; actions: Action[] }
type Link = {caseId:string;action:string;eventId:string}
type Props = {
  state: { designer?:{ releases?:{process:string,firstParty?:boolean}[] }; live?:boolean; now: string; actor: Actor; actors: Actor[]; definitions: Definition[]; cases: { items: Item[] } }
  navigate: (route:string,id?:string) => void
  send: (cmd:Record<string,unknown>) => Promise<unknown>
}
type ActorSpecific = { item: Item; now: string } & Props
type Permission = { appeal: boolean; resolve: boolean; effects: Record<string,string[]> }

const pretty = (s:string) => (s || '').replace(/[-_]/g,' ').replace(/^./, c => c.toUpperCase())
const names: Record<string,string> = {
  'process-change':'Process change', release:'Software release', permit:'Civilian permit', purchase:'Procurement'
}
const processName = (key:string) => Object.hasOwn(names,key) ? names[key] : pretty(key)
const commandName: Record<string,string> = {
  'case.appeal':'File appeal', 'case.resolve':'Resolve appeal', 'case.effect':'Reconcile effect'
}
const outcomeNames: Record<string,string> = {
  accept:'Accept', deny:'Deny', return:'Return for correction', reopen:'Reopen case', affirm:'Affirm decision',
  confirm:'Confirm delivery', uncertain:'Mark uncertain', cancel:'Cancel delivery'
}
const when = (iso?:string) => iso ? new Date(iso).toLocaleString(undefined, {month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'}) : '—'
const last = (item:Item) => item.history[item.history.length-1]
const nameOf = (actors:Actor[],id:string) => actors.find(p=>p.id===id)?.name || id
const errorText = (error:unknown) => error instanceof Error ? error.message : String(error)
const stepsFor = (state:Props['state'],item: Item,now:string,actor=state.actor):Step[] =>
  available(state.cases,item.id,{actor,now})
const permitted = (item:Item,actor:Actor,now:string):Permission => permissions(item,actor,now)
const needsCorrection = (item:Item,step:Step) => !!item.returned?.support.includes(item.facts[step.id]?.id)
const mayNeedAttention = (item:Item) => ['denied','appealed','returned'].includes(item.status) || item.effects.some(e=>['reconciliation','uncertain'].includes(e.status))

function ProcessIcon({id}:{id:string}) {
  const Icon = id==='release' ? GitBranch : id==='permit' ? Landmark : id==='purchase' ? Package : Files
  return <span className={'wc-process wc-process-'+id}><Icon size={18}/></span>
}

function Status({value}:{value:string}) {
  return <span className={'wc-status wc-status-'+value}><i/>{pretty(value)}</span>
}

function Modal({title,children,dismiss}:{title:string;children:ReactNode;dismiss:()=>void}) {
  const ref=useRef<HTMLDialogElement>(null)
  useEffect(()=>{
    const dialog=ref.current!
    dialog.showModal()
    return ()=>dialog.close()
  },[])
  return <dialog ref={ref} className="wc-modal" aria-label={title} onCancel={e=>{e.preventDefault();dismiss()}}>
    <div className="wc-row wc-between"><h2>{title}</h2><button className="wc-icon" aria-label="Close" type="button" onClick={dismiss}><X size={17}/></button></div>
    {children}
  </dialog>
}

function NewCase({state,send,navigate,close}:Props & {close:()=>void}) {
  const [title,setTitle]=useState('')
  const [key,setKey]=useState(state.definitions[0]?.object || '')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const definition=state.definitions.find(d=>d.object===key)
  async function open(e:FormEvent) {
    e.preventDefault()
    if(!title.trim() || !definition || busy) return
    setBusy(true)
    try {
      const id='case-'+Array.from(crypto.getRandomValues(new Uint8Array(8)),v=>v.toString(16).padStart(2,'0')).join('')
      await send({type:'case.open',process:key,caseId:id,title:title.trim()})
      close()
      navigate('cases',id)
    } catch(e) {setBusy(false);setError(errorText(e))}
  }
  return <Modal title="New case" dismiss={()=>{if(!busy)close()}}>
    <form onSubmit={open} className="wc-form">
      <label>Case title<input required maxLength={180} value={title} autoFocus placeholder="Enter a descriptive title" onChange={e=>setTitle(e.target.value)}/></label>
      <label>Published process<select required value={key} onChange={e=>setKey(e.target.value)}>
        {state.definitions.map(d=><option key={d.object} value={d.object}>{processName(d.object)}</option>)}
      </select></label>
      {definition && <div className="wc-inset"><b>{definition.actions.length} steps</b><p>{definition.objective}</p><p>{definition.actions.map(a=>pretty(a.id)).join(' · ')}</p></div>}
      <p>Opening as <b>{state.actor.name}</b>. This case keeps the selected process version.</p>
      {error && <p role="alert" className="wc-error">{error}</p>}
      <div className="wc-row wc-end"><button className="wc-btn" disabled={busy} type="button" onClick={close}>Cancel</button><button className="wc-btn wc-primary" disabled={busy || !title.trim() || !definition}>{busy?'Opening…':'Open case'} <ArrowRight size={15}/></button></div>
    </form>
  </Modal>
}

function CaseList(props:Props & {now:string}) {
  const {state,navigate,now}=props
  const [isNew,setIsNew]=useState(false)
  const [search,setSearch]=useState('')
  const [filter,setFilter]=useState('All cases')
  const [process,setProcess]=useState('')
  const all:Item[]=state.cases.items.map(item=>project(item,now))
  const filtered=all.filter(item=>{
    const name=processName(item.definition.object)
    return (!process || item.definition.object===process) && [name,item.title,item.id].some(s=>s.toLowerCase().includes(search.trim().toLowerCase()))
  })
  const groups:Record<string,Item[]>={
    'All cases':filtered,
    'My work':filtered.filter(item=>{
      const p=permitted(item,state.actor,now)
      return p.appeal || p.resolve || Object.values(p.effects).some(x=>x.length) || stepsFor(state,item,now).some(s=>s.eligible && (!s.current || needsCorrection(item,s)))
    }),
    'Needs attention':filtered.filter(mayNeedAttention),
    'Completed':filtered.filter(item=>item.status==='completed'),
  }
  const cases=groups[filter].slice().sort((a,b)=>(last(b)?.at || '').localeCompare(last(a)?.at || ''))
  return <>
    <header className="wc-row wc-between wc-header">
      <div><h1>Cases</h1><p>Track active work, review evidence and record decisions.</p></div>
      <button type="button" className="wc-btn wc-primary" onClick={()=>setIsNew(true)} disabled={!state.definitions.length}><Plus size={16}/>New case</button>
    </header>
    <div className="wc-controls">
      <div className="wc-tabs">{Object.entries(groups).map(([label,items])=>
        <button type="button" aria-pressed={filter===label} key={label} onClick={()=>setFilter(label)}>{label} <span>{items.length}</span></button>)}</div>
      <div className="wc-row wc-search">
        <label><Search size={15}/><input type="search" aria-label="Search cases" placeholder="Search cases" value={search} onChange={e=>setSearch(e.target.value)}/></label>
        <select aria-label="Filter by process" value={process} onChange={e=>setProcess(e.target.value)}>
          <option value="">All processes</option>
          {[...new Set(all.map(item=>item.definition.object))].map(key=><option value={key} key={key}>{processName(key)}</option>)}
        </select>
      </div>
    </div>
    <div className="wc-panel">
      {cases.length>0 ? <><div className="wc-record wc-columns"><span>Case</span><span>Status</span><span>Milestones</span><span>Last activity</span><span/></div>
        {cases.map(item=>{
          const entry=last(item)
          const steps=stepsFor(state,item,now)
          return <button type="button" key={item.id} className="wc-record wc-entry" onClick={()=>navigate('cases',item.id)}>
            <span className="wc-row"><ProcessIcon id={item.definition.object}/><span><strong>{item.title}</strong><small>{processName(item.definition.object)} · {item.id}</small></span></span>
            <Status value={item.status}/>
            <span className="wc-progress"><span>{steps.map(s=><i key={s.id} data-current={s.current}/>)}</span>{steps.filter(a=>a.current).length}/{steps.length}</span>
            <span className="wc-date">{when(entry?.at)}<small>{entry && nameOf(state.actors,entry.actor)}</small></span>
            <ChevronRight className="wc-go" size={17}/>
          </button>
        })}
      </> : <div className="wc-empty"><FolderOpen size={26}/><h3>{all.length?'No matching cases':'No cases yet'}</h3>
        {all.length ? <button className="wc-btn" onClick={()=>{setFilter('All cases');setSearch('');setProcess('')}}>Clear filters</button> : <p>Choose a published process to open your first case.</p>}</div>}
    </div>
    {isNew && <NewCase {...props} close={()=>setIsNew(false)}/>}
  </>
}

function Timeline({item,state}:ActorSpecific) {
  return <section className="wc-panel wc-timeline">
    {item.history.slice().reverse().map((entry,i)=>{
      const active=item.facts[entry.action]?.id===entry.id
      return <details key={entry.id} open={i===0}>
        <summary><span className="wc-number">R{entry.revision}</span>
          <span className="wc-main"><strong>{pretty(entry.action)} · {pretty(entry.outcome)}</strong>
            <small>{nameOf(state.actors,entry.actor)} · {when(entry.at)}</small></span>
          {active && <Status value="current"/>}
          <ChevronRight size={16}/>
        </summary>
        <div className="wc-body">
          {entry.evidence && <p className="wc-evidence">{entry.evidence}</p>}
          {!!entry.invalidated?.length && <p className="wc-warning">Invalidated evidence · {entry.invalidated.map(pretty).join(', ')}</p>}
          {!!entry.support?.length && <p>Supported by {entry.support.map(id=>{const found=item.history.find(e=>e.id===id);return found?'R'+found.revision+' '+pretty(found.action):id}).join(', ')}</p>}
          {entry.links?.map(l=><small key={l.eventId}>Linked · {l.caseId} · {pretty(l.action)} · {l.eventId}</small>)}
          {entry.validUntil && <p>Valid until {when(entry.validUntil)}</p>}
          <small>Receipt · {entry.id}</small>
        </div>
      </details>
    })}
  </section>
}

function replaces(item:Item,id:string):string[] {
  const seen=new Set([id])
  let changed=true
  while(changed) {
    changed=false
    for(const action of item.definition.actions) {
      if (seen.has(action.id) || !action.requires.some(r=>seen.has(r))) continue
      seen.add(action.id)
      changed=true
    }
  }
  return [...seen].filter(a=>a!==id && item.facts[a])
}

type WorkProps = ActorSpecific & {
  type: 'case.act'|'case.appeal'|'case.resolve'|'case.effect'
  step?: Step
  effect?: Effect
  done: (text:string)=>void
}

function RecordAction({item,state,send,type,now,step,effect,done}:WorkProps) {
  const [evidence,setEvidence]=useState('')
  const [error,setError]=useState('')
  const [outcome,setOutcome]=useState('')
  const [until,setUntil]=useState('')
  const [busy,setBusy]=useState(false)
  const [confirm,setConfirm]=useState(false)

  const title=step ? pretty(step.id) : commandName[type]
  const current=step ? item.facts[step.id] : null
  const dependencies=step?.requires.map(id=>item.facts[id]).filter(Boolean) || []
  const [chosen,choose]=useState<string[]>([])
  const [revoke,setRevoke]=useState(false)
  const [reason,explain]=useState('')
  const mandatory=step?item.requiredLinks?.[step.id]||[]:[]
  const candidates=state.live&&step&&!firstParty(state,item)?state.cases.items
    .filter(c=>c.id!==item.id&&!firstParty(state,c))
    .flatMap(c=>Object.values(c.facts).map(f=>({
      title:c.title,caseId:c.id,action:f.action,eventId:f.id,f,
      required:mandatory.some(l=>l.caseId===c.id&&l.action===f.action)
    }))):[]
  const selected=candidates.filter(l=>l.required||chosen.includes(l.eventId))
  const missingLink=mandatory.filter(l=>!selected.some(a=>a.caseId===l.caseId&&a.action===l.action))
  const impact=current && step ? replaces(item,step.id) : []
  function options(actor:Actor):string[] {
    if (step) {
      const a=actor.id===state.actor.id ? step : stepsFor(state,item,now,actor).find(s=>s.id===step.id)
      return a?.eligible ? a.outcomes : []
    }
    const access=permitted(item,actor,now)
    if(effect) return (access.effects[effect.id] || []).filter(v=>!state.live||effect.status==='queued'&&v==='cancel')
    if(type==='case.appeal') return access.appeal ? ['appeal'] : []
    return access.resolve ? ['reopen','affirm'] : []
  }
  const allowed=options(state.actor)
  const potential=state.actors.filter(p=>p.id!==state.actor.id && options(p).length>0)
  const result=allowed.includes(outcome) ? outcome : allowed[0]
  const currentEffect=step?.effect && result!=='return' ? result==='deny' ? 'decision-notice' : step.effect : null
  const origin=type==='case.resolve' ? item.appeal : type==='case.appeal' ? item.denial : effect ? item.history.find(e=>e.id===effect.id) : null
  const evidenceTypes=step?.evidence.map(pretty).join(', ') || (type==='case.appeal' ? 'Reason and supporting evidence' : 'Reason or receipt')
  const reviewTime=until && result==='accept' && step ? new Date(until) : null
  const expired=reviewTime && !(reviewTime.getTime()>Date.parse(now))
  const label=outcomeNames[result] || title
  async function perform(cmd:Record<string,unknown>) {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await send(cmd)
      if(cmd.type==='case.revoke')done('Evidence revoked. Dependent actions must be reviewed again.')
      if(type===cmd.type) done(title+' recorded for '+state.actor.name+'.')
    } catch(e) {setError(errorText(e))}
    finally {setBusy(false);setConfirm(false)}
  }
  function record() {
    if(!allowed.length || !evidence.trim() || expired) return
    const cmd:Record<string,unknown>={type,caseId:item.id,revision:item.revision,evidence:evidence.trim()}
    if (step) {cmd.action=step.id;cmd.support=step.support}
    if (result!=='appeal') cmd.outcome=result
    if (effect) cmd.effectId=effect.id
    if(result!=='return'&&selected.length)cmd.links=selected.map(({caseId,action,eventId})=>({caseId,action,eventId}))
    if (reviewTime) cmd.validUntil=reviewTime.toISOString()
    void perform(cmd)
  }
  return <section className="wc-panel wc-form wc-body">
    <div className="wc-row wc-between"><h2>{title}</h2>{step && <Status value={step.current?'current':step.eligible?'ready':'pending'}/>}</div>
    {step && <div className="wc-rules">
      <div><b>Role</b><span>{pretty(step.role)} · {pretty(step.kind)}</span></div>
      {!!step.requires.length && <div><b>Requires</b><span>{step.requires.map(pretty).join(', ')}</span></div>}
      {!!step.independentOf.length && <div><b>Independent of</b><span>{step.independentOf.map(pretty).join(', ')}</span></div>}
      {step.effect && <div><b>Effect</b><span>{pretty(step.effect)}</span></div>}
    </div>}
    {effect && <div className="wc-inset"><b>{pretty(effect.kind)}</b> · {pretty(effect.status)}<small>{effect.id}</small><p>Record the delivery result using its receipt. This action does not contact a provider.</p></div>}
    {(current || origin) && <div className="wc-inset">
      <b>{current ? (step?.current?'Current evidence':'Last evidence') : pretty(origin?.action || '')}</b>
      <p className="wc-evidence">{(current || origin)?.evidence}</p>
      <small>{nameOf(state.actors,(current || origin)!.actor)} · {when((current || origin)?.at)}</small>
      {current?.links?.map(l=><small key={l.eventId}>Linked · {l.caseId} · {pretty(l.action)}</small>)}
      {current&&state.live&&state.actor.kind==='person'&&(state.actor.id===current.actor||state.actor.roles.includes('steward'))&&
        <button type="button" className="wc-btn" onClick={()=>setRevoke(true)}>Revoke evidence</button>}
      {current?.validUntil && <small>Valid until {when(current.validUntil)}</small>}
    </div>}
    {error && <div role="alert" className="wc-error">{error}</div>}
    {revoke&&current&&<Modal title="Revoke evidence" dismiss={()=>setRevoke(false)}>
      <div className="wc-form">
        <p>Revoke {pretty(current.action)} from {item.id}. This reopens all dependent actions across cases. Previous deliveries may need reconciliation.</p>
        <label>Reason<textarea value={reason} onChange={e=>explain(e.target.value)} maxLength={16000}/></label>
        <button className="wc-btn" type="button" disabled={busy||!reason.trim()} onClick={()=>{
          setRevoke(false)
          void perform({type:'case.revoke',caseId:item.id,revision:item.revision,action:current.action,eventId:current.id,evidence:reason.trim()})
        }}>Sign revocation</button>
      </div>
    </Modal>}
    {allowed.length===0 ? <>
      <p className="wc-row"><LockKeyhole size={15}/>{step?.reason || 'The selected actor cannot record this action.'}</p>
      {state.live&&!!potential.length&&<small>Eligible members · {potential.map(p=>p.name).join(', ')}</small>}
      {!state.live&&!!potential.length && <div className="wc-form">
        <small>Switch actor for this action</small>
        {potential.map(p=><button type="button" key={p.id} className="wc-btn" disabled={busy} onClick={()=>perform({type:'session.select',actorId:p.id})}>
          <UserRound size={15}/>Switch to {p.name}<ArrowRight size={14}/>
        </button>)}
      </div>}
    </> : <form className="wc-form" onSubmit={e=>{e.preventDefault();setConfirm(true)}}>
      {allowed.length>1 && <label>Outcome<select value={result} onChange={e=>setOutcome(e.target.value)}>
        {allowed.map(o=><option key={o} value={o}>{outcomeNames[o] || pretty(o)}</option>)}
      </select></label>}
      {step&&result!=='return'&&!!(candidates.length||mandatory.length)&&<details className="wc-linked" open={!!mandatory.length}>
        <summary>Link evidence from other cases ({selected.length})</summary>
        <p>Every linked step becomes required for future revisions. A correction, expiry or revocation reopens this step.</p>
        {candidates.map(l=><label key={l.eventId}>
          <input type="checkbox" disabled={l.required} checked={l.required||chosen.includes(l.eventId)}
            onChange={e=>choose(e.target.checked?[...chosen,l.eventId]:chosen.filter(id=>id!==l.eventId))}/>
          <span>{l.caseId} · {l.title} · {pretty(l.action)} · R{l.f.revision}{l.required?' (required)':''}</span></label>)}
        {missingLink.map(l=><p key={l.caseId+l.action} className="wc-error">Waiting for {l.caseId} · {pretty(l.action)}</p>)}
      </details>}
      <label>{evidenceTypes}<textarea required rows={4} maxLength={16000} value={evidence} onChange={e=>setEvidence(e.target.value)} placeholder="Describe what you verified or paste a reference…"/></label>
      {step && result==='accept' && <label>Expires at (optional, local time)<input type="datetime-local" value={until} onChange={e=>setUntil(e.target.value)}/></label>}
      {expired && <div className="wc-error" role="alert">Choose a future time or remove the expiry.</div>}
      <button disabled={busy || !evidence.trim() || !!expired || (result!=='return'&&!!missingLink.length)} type="submit" className="wc-btn wc-primary">Review {current?'change':'action'} <ArrowRight size={15}/></button>
      <small>Recording as {state.actor.name}</small>
    </form>}
    {confirm && allowed.length>0 && <Modal title={'Review · '+title} dismiss={()=>{if(!busy)setConfirm(false)}}>
      <div className="wc-form">
        <p><b>{item.title}</b> · Revision {item.revision}<br/>{state.actor.name} · {label}</p>
        {result!=='return'&&selected.map(l=><div key={l.eventId} className="wc-inset">
          <b>Linked · {l.caseId} · {pretty(l.action)} · R{l.f.revision}</b><p className="wc-evidence">{l.f.evidence}</p>
          <small>{l.eventId}</small></div>)}
        {dependencies.map(dep=><div key={dep.id} className="wc-inset">
          <b>{pretty(dep.action)}</b> · {nameOf(state.actors,dep.actor)}
          <p className="wc-evidence">{dep.evidence}</p>
        </div>)}
        <div className="wc-inset"><b>{evidenceTypes}</b><p className="wc-evidence">{evidence}</p>
          {reviewTime && <p>Valid until {when(reviewTime.toISOString())}</p>}</div>
        {currentEffect && <p>This queues <b>{pretty(currentEffect)}</b>. Delivery is tracked separately.</p>}
        {effect && <p>Effect · {pretty(effect.kind)} · {effect.id}</p>}
        {impact.length>0 && <p className="wc-warning">Replacing this evidence may reopen {impact.map(pretty).join(', ')}. Any completed deliveries remain on record.</p>}
        {expired && <p className="wc-error" role="alert">The evidence expiry has passed. Go back to update it.</p>}
        <div className="wc-row wc-end"><button type="button" className="wc-btn" disabled={busy} onClick={()=>setConfirm(false)}>Go back</button>
          <button type="button" className="wc-btn wc-primary" disabled={busy || !!expired} onClick={record}><Check size={15}/>{busy?'Recording…':'Confirm · '+label}</button>
        </div>
      </div>
    </Modal>}
  </section>
}

function Detail(props:ActorSpecific) {
  const {item,state,now,navigate}=props
  const [tab,setTab]=useState('Milestones')
  const [selected,setSelected]=useState('')
  const [feedback,setFeedback]=useState('')
  const steps=stepsFor(state,item,now)
  const firstReady=steps.find(s=>s.eligible && needsCorrection(item,s)) ||
    steps.find(s=>needsCorrection(item,s)) ||
    steps.find(s=>!s.current && s.eligible) ||
    steps.find(s=>!s.current && s.requires.every(id=>item.facts[id])) ||
    steps.find(s=>!s.current) || steps[steps.length-1]
  const step=steps.find(a=>a.id===selected) || firstReady
  const openEffects=item.effects.filter(e=>!['confirmed','cancelled'].includes(e.status))
  const effect=item.effects.find(e=>e.id===selected) || openEffects[0] || item.effects[item.effects.length-1]
  const canAppeal=item.denial && !item.appeal
  const inReview=item.appeal?.outcome==='pending'
  const special=canAppeal || inReview
  const tabs=['Milestones','History','Effects']
  if(special || item.appeal) tabs.push('Appeal')
  const currentTab=tabs.includes(tab) ? tab : tabs[0]
  const count:Record<string,number|string>={History:item.history.length,Effects:item.effects.length,Milestones:steps.filter(s=>s.current).length+'/'+steps.length}
  const select=(tabId:string,id='')=>{setTab(tabId);setSelected(id);setFeedback('')}
  const done=(text:string)=>{setFeedback(text);setSelected('')}
  const formKey=[state.actor.id,item.id,item.revision,currentTab,step.id,effect?.id].join(':')
  return <>
    <button type="button" className="wc-back" onClick={()=>navigate('cases')}><ArrowLeft size={15}/>All cases</button>
    {state.live&&state.designer?.releases?.some(r=>r.process===item.definition.object&&r.firstParty)&&<span className="badge">First-party approval</span>}
    <header className="wc-header">
      <div className="wc-row wc-wrap"><h1>{item.title}</h1><Status value={item.status}/></div>
      <p>{item.definition.objective}</p>
      <div className="wc-meta"><b>{processName(item.definition.object)}</b><span>{item.id}</span><span>Revision {item.revision}</span><span>Opened by {nameOf(state.actors,item.openedBy)}</span></div>
    </header>
    {feedback && <div className="wc-row wc-success" role="status"><CheckCircle2 size={16}/>{feedback}</div>}
    {special && currentTab!=='Appeal' && <button type="button" className="wc-alert wc-row" onClick={()=>select('Appeal')}><AlertTriangle size={18}/>{inReview?'An independent review is needed.':'A decision was denied. View appeal options.'}<ChevronRight size={17}/></button>}
    {item.returned && <p className="wc-warning">Correction requested for {pretty(item.returned.action)}. Review the evidence and update the supporting steps.<br/>{item.returned.evidence}</p>}
    {openEffects.length>0 && currentTab!=='Effects' && <button type="button" className="wc-alert wc-row" onClick={()=>select('Effects')}>
      <Clock3 size={16}/>{openEffects.length} {openEffects.length===1?'effect needs':'effects need'} a delivery receipt.<ChevronRight size={17}/></button>}
    <div className="wc-tabs wc-tabs-detail">
      {tabs.map(t=><button type="button" key={t} aria-pressed={currentTab===t} onClick={()=>select(t)}>
        {t} {count[t]!==undefined && <span>{count[t]}</span>}
      </button>)}
    </div>
    {currentTab==='Milestones' && <div className="wc-split">
      <section className="wc-panel wc-steps">
        {steps.map((s,i)=>{
          const fact=item.facts[s.id]
          const missing=s.requires.filter(id=>!item.facts[id])
          const live=needsCorrection(item,s) ? 'review' : s.current ? 'complete' : s.eligible ? 'ready' : 'waiting'
          const Icon=s.current ? CheckCircle2 : s.eligible ? CircleDot : Circle
          return <button key={s.id} className="wc-step wc-row" type="button" aria-pressed={step.id===s.id} onClick={()=>select('Milestones',s.id)}>
            <span className={'wc-step-icon wc-step-'+live}><Icon size={19}/></span>
            <span className="wc-main">
              <strong>{i+1}. {pretty(s.id)}</strong>
              <small>{fact ? nameOf(state.actors,fact.actor)+' · '+when(fact.at) : missing.length ? 'Requires '+missing.map(pretty).join(', ') : pretty(s.role)+' · '+pretty(s.kind)}</small>
            </span>
            <Status value={live}/><ChevronRight size={15}/>
          </button>
        })}
      </section>
      <RecordAction key={formKey} {...props} type="case.act" step={step} done={done}/>
    </div>}
    {currentTab==='History' && <Timeline {...props}/>}
    {currentTab==='Effects' && (effect ? <div className="wc-split">
      <section className="wc-panel wc-steps">
        {item.effects.slice().reverse().map(e=><button className="wc-step wc-row" type="button" key={e.id} aria-pressed={effect.id===e.id} onClick={()=>select('Effects',e.id)}>
          <FileCheck2 size={19}/><span className="wc-main"><strong>{pretty(e.kind)}</strong><small>{pretty(e.action)} · {when(e.at)}</small></span><Status value={e.status}/><ChevronRight size={15}/>
        </button>)}
      </section>
      {(['confirmed','cancelled'].includes(effect.status) || (state.live && effect.status!=='queued')) ?
        <section className="wc-panel wc-body wc-form"><h2>{pretty(effect.kind)}</h2><Status value={effect.status}/><p>{effect.id}</p>
          <button type="button" className="wc-btn" onClick={()=>select('History')}>View history <ArrowRight size={15}/></button></section>
        : <RecordAction key={formKey} {...props} type="case.effect" effect={effect} done={done}/>}
    </div> : <section className="wc-panel wc-empty"><FileCheck2 size={23}/><h3>No effects yet</h3><p>Delivery records appear here after an action requests an effect.</p></section>)}
    {currentTab==='Appeal' && <div className="wc-split">
      <section className="wc-panel wc-body wc-form">
        <h2>Decision review</h2>
        {item.history.filter(e=>e.outcome==='deny' || ['appeal','resolve'].includes(e.action)).map(e=><div className="wc-inset" key={e.id}>
          <strong>R{e.revision} · {pretty(e.outcome)}</strong><p className="wc-evidence">{e.evidence}</p>
          <small>{nameOf(state.actors,e.actor)} · {when(e.at)}</small>
        </div>)}
        <p>Participants may appeal a denial. An independent officer can affirm the decision or reopen the case for corrections.</p>
      </section>
      {special && <RecordAction key={formKey} {...props} type={canAppeal?'case.appeal':'case.resolve'} done={done}/>}
    </div>}
    <details className="wc-lock"><summary>Process version</summary><p>{item.lock}</p></details>
  </>
}

export default function Cases(props:Props) {
  const id=window.location.hash.split('/')[2]
  if(props.state.live){
    const definitions=props.state.definitions.filter(d=>d.object!=='process-change')
    if(!definitions.length&&!id)return <div className="stack"><h1>Cases</h1>
      <section className="wc-cases"><div className="wc-panel wc-empty"><FolderOpen size={25}/><h2>Publish a process first</h2>
        <p>Cases follow an approved process. Define the steps, assign roles and obtain independent review before opening your first case.</p>
        <button className="wc-btn wc-primary" type="button" onClick={()=>props.navigate('designer')}>Open process studio</button>
      </div></section></div>
    props={...props,state:{...props.state,definitions}}
  }
  const {now,cases}=props.state
  const item=cases.items.find(c=>c.id===id)
  return <div className="wc-cases">
    {!id ? <CaseList {...props} now={now}/> : item ?
      <Detail key={item.id} {...props} item={project(item,now)} now={now}/> :
      <section className="wc-panel wc-empty"><FolderOpen size={25}/><h2>Case unavailable</h2>
        <button type="button" className="wc-btn" onClick={()=>props.navigate('cases')}><ArrowLeft size={15}/>All cases</button>
      </section>}
  </div>
}
