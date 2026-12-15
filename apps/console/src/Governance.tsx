import React, { createContext, useContext, useEffect, useRef, useState } from 'react'
import {
  ArrowRight, BadgeCheck, BookOpen, Check, ChevronRight, Clock3, FilePenLine,
  Landmark, Plus, RefreshCcw, ShieldCheck, UserRound, UsersRound, Vote, X
} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import { qualified, recoveryPlan } from '../../../packages/governance/recovery.ts'
import { tally, healthComplete } from '../../../packages/governance/index.ts'
import './governance.css'

import type {Actor as Participant, Assignment, Charter as Rules, Governance as Constitution, Proposal as Motion, Inquiry as Review, Totals as WeightedTotals} from '../../../packages/governance/types.ts'

type Actor = Participant & {name:string}
type Command = {type: string; [key: string]: unknown}
type Seat = {actor:string; weight?:number}
const choices = ['yes','no','abstain'] as const
type Totals = Omit<WeightedTotals,'total'> & {total?:number}
type Petition = {id:string; digest:string}
type GovernanceProps = {
  state:{governance:Constitution; live?:boolean; actors:Actor[]; actor:Actor; now:string}
  send:(command:Command)=>Promise<unknown>
  navigate:(section:string,key:string)=>void
}
type Data = {
  live: boolean
  g: Constitution; people: Actor[]; actor: Actor; now: string; busy: boolean
  name: (id: string) => string
  run: (command: Command) => Promise<boolean>
  open: (modal: string) => void
  route: (tab: string) => void
}
const Context = createContext<Data>(null!)
const useGov = () => useContext(Context)
const date = (value?: string) => value ? new Date(value).toLocaleString('en-US', {month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'}) : '—'
const title = (s:string) => s ? s.charAt(0).toUpperCase() + s.slice(1).replaceAll('-', ' ') : ''
const fields = [
  ['quorum','Quorum','%',51,100],
  ['threshold','Approval','%',51,100],
  ['minControllers','Independent controllers','',2,0],
  ['noticeHours','Notice window',' h',1,336],
  ['actingHours','Acting limit',' h',1,720]
] as const
const tabs = [
  ['charter','Constitution',BookOpen],
  ['proposals','Proposals',Vote],
  ['succession','Succession',RefreshCcw],
  ['people','People',UsersRound]
] as const
const evidenceHash=(value:FormDataEntryValue|null)=>hash(['evidence',String(value).normalize('NFC').trim()])
function localTime(value:string){
  const at=new Date(value)
  return new Date(at.getTime()-at.getTimezoneOffset()*60000).toISOString().slice(0,-1)
}
const protectedRoles = ['owner','member','executive','board','publisher','director','registrar','steward']

function Seal({digest}:{digest:string}) {
  return <details className="gov-seal">
    <summary>View fingerprint</summary>
    <code>{digest}</code>
  </details>
}
function Status({status}:{status:string}) {
  return <span className={'gov-status gov-status-'+status}>{title(status)}</span>
}
function Switch({id}:{id:string}) {
  const {actor,run,name,busy,live} = useGov()
  if (id===actor.id) return <span className="gov-self">{name(id)} · you</span>
  if(live)return <span>{name(id)}</span>
  return <button type="button" className="gov-switch" disabled={busy} onClick={()=>run({type:'session.select',actorId:id})}
    title={'Switch to '+name(id)} aria-label={'Switch to '+name(id)}>{name(id)}<ArrowRight size={13}/></button>
}
function Roles({ids,label}:{ids:string[]; label:string}) {
  return <div className="gov-inline"><span className="gov-muted">{label}</span>
    {ids.map(id=><Switch key={id} id={id}/>)}{!ids.length && <span>None eligible</span>}</div>
}

function Summary({rules,before}:{rules:Rules;before?:Rules}) {
  return <div className="gov-summary">
    {before && before.mission!==rules.mission && <del>{before.mission}</del>}
    <p>{rules.mission}</p>
    <dl>{fields.map(([key,label,unit])=>
      <div key={key}><dt>{label}</dt><dd>
        {before && before[key]!==rules[key] && <del>{before[key]}{unit}</del>}
        {rules[key]}{unit}
      </dd></div>)}</dl>
  </div>
}

function RulesForm({value,change}:{value:Rules;change:(rules:Rules)=>void}) {
  const {people,g}=useGov()
  return <>
    <label>Mission<textarea required minLength={3} maxLength={500} rows={3}
      value={value.mission} onChange={e=>change({...value,mission:e.target.value})}/></label>
    <div className="gov-fields">{fields.map(([key,label,unit,min,max])=>
      <label key={key}>{label}{unit ? ' ('+unit.trim()+')':''}
        <input type="number" required step={1} min={min} max={max || g.collective?.executives.length || people.filter(a=>a.roles.includes('board')).length}
          value={value[key] || ''} onChange={e=>change({...value,[key]:Number(e.target.value)})}/>
      </label>)}</div>
  </>
}

function Founding() {
  const {g,actor,busy,open,name}=useGov()
  const {founders,consents,digest}=g.formation
  const founder=founders.includes(actor.id)
  const signed=consents.some((x)=>x.actor===actor.id)
  const complete=founders.every((id:string)=>consents.some((x)=>x.actor===id))
  return <div className="gov-stack">
    <section className="gov-card">
      <div className="gov-row"><h2>Founding agreement</h2><Status status="provisional"/></div>
      <p>Each founder must agree to this exact packet. Revising the agreement clears all prior consents.</p>
      <h3>{g.name}</h3><Summary rules={g.charter}/>{digest && <Seal digest={digest}/>}
      {founder && <button type="button" onClick={()=>open('found')}><FilePenLine size={15}/>Edit terms</button>}
    </section>
    <section className="gov-card">
      <h2>Founders · {consents.length} of {founders.length} signed</h2>
      {founders.map((id:string)=>{
        const consent=consents.find((x)=>x.actor===id)
        return <div className="gov-line" key={id}><Switch id={id}/>
          {consent ? <span>Signed · {date(consent.at)}</span> : <Status status="pending"/>}</div>
      })}
      <div className="gov-inline">
        {founder && !signed && <button disabled={busy} className="gov-strong" onClick={()=>open('consent')}>Review & sign as {name(actor.id)}</button>}
        {founder && signed && <button disabled={busy} onClick={()=>open('withdraw')}>Withdraw consent</button>}
        {founder && complete && <button disabled={busy} className="gov-strong" onClick={()=>open('constitute')}>Form organization</button>}
      </div>
    </section>
  </div>
}

function Constitution() {
  const {g,actor,people,name,route,open,now,live}=useGov()
  const [selected,set]=useState<number>()
  const history=[...g.history].sort((a,b)=>b.version-a.version)
  const current=history.find(v=>v.version===selected) || history[0]
  const active=!current || current.version===g.version
  const previous=history.find(v=>v.version===current?.version-1)
  const directors=people.filter(a=>a.roles.includes('board'))
  const awaiting=g.proposals.filter((p)=>p.status==='open' && (!p.expiresAt||Date.parse(now)<Date.parse(p.expiresAt)))
  const drafting=actor.kind==='person'
  return <div className="gov-columns">
    <div className="gov-stack">
      <section className="gov-card">
        <div className="gov-row">
          <span className="gov-icon"><Landmark size={20}/></span>
          <span className="gov-overline">{g.name} · v{current?.version ?? g.version}</span>
          <Status status={active?'active':'historical'}/>
        </div>
        <h2>Organizational mandate</h2>
        {live&&!g.joint&&!g.collective&&directors.length<g.charter.minControllers&&<p role="status">The board needs {g.charter.minControllers} independent members before it can authorize a change. Invite additional board members and an independent publisher.</p>}
        <Summary rules={current?.charter ?? g.charter} before={previous?.charter}/>
        {current?.collective && <p>Publication delay at adoption · {current.collective.delayHours} h</p>}
        {current?.digest && <Seal digest={current.digest}/>}
        <div className="gov-foot">{current?.seeded ? (live?"Founding agreement":"Initial charter · simulation") : current?.actor && <>Recorded by {name(current.actor)} {current.at && <>· {date(current.at)}</>}</>}
        {previous && <p>Crossed-out values are from v{previous.version}.</p>}</div>
      </section>
      <section className="gov-card">
        <div className="gov-row"><h2>Board</h2><span className="gov-muted">{directors.length} seats</span></div>
        <p>{g.collective?'The board can replace all executives together. Constitutional changes require separate approval by both bodies.':'The current rules apply to their own replacement. A successful vote still needs an independent publisher.'}</p>
        {directors.map(a=><div className="gov-line" key={a.id}>
          <Switch id={a.id}/><span className="gov-muted">{g.collective?'Weight '+g.collective.board.find((s)=>s.actor===a.id)?.weight:'1 vote'}</span>
        </div>)}
        {g.collective && <>
          <h2>Executive council</h2>
          {g.collective.executives.map((s)=><div className="gov-line" key={s.actor}>
            <Switch id={s.actor}/><span className="gov-muted">Weight {s.weight}</span>
          </div>)}
          <p>Governance rules v{g.collective.version} · {g.collective.delayHours} hours before publication of amendments or executive appointments.</p>
          {drafting && <button onClick={()=>open('slate')}>Replace executive team</button>}
        </>}
        <button className="gov-ghost" onClick={()=>route('people')}>All appointments <ChevronRight size={15}/></button>
      </section>
    </div>
    <div className="gov-stack">
      <section className="gov-card">
        <div className="gov-row"><h2>Decisions</h2><Status status={awaiting.length?'open':'current'}/></div>
        <p>{awaiting.length ? awaiting.length+' pending '+(awaiting.length===1?'proposal':'proposals') : 'No proposals awaiting a decision.'}</p>
        {awaiting.map((p)=><button className="gov-history" key={p.id} onClick={()=>route(p.id)}>{p.title}<ChevronRight size={16}/></button>)}
        {!live&&!drafting && <p>Switch to a person to propose a change.</p>}
        <button className="gov-ghost" onClick={()=>route('proposals')}>See all proposals<ChevronRight size={14}/></button>
      </section>
      {g.joint && <Recovery/>}
      <section className="gov-card">
        <h2>Version history</h2>
        {history.map(v=><button className="gov-history" key={v.version} aria-pressed={current===v} onClick={()=>set(v.version)}>
          <span>v{v.version}<small>{v.at && !v.seeded ? date(v.at) : 'Founding agreement'}</small></span>
          {v.version===g.version && <Status status="active"/>}
          <ChevronRight size={16}/>
        </button>)}
        {g.formation && <details>
          <summary>Founding agreement</summary>
          {g.formation.founders.map((id:string)=>{
            const consent=g.formation.consents.find((c)=>c.actor===id)
            return <div className="gov-line" key={id}><b>{name(id)}</b>
              <span>{consent?.at ? date(consent.at) : 'Initial roster'}</span></div>
          })}
          {g.formation.digest && <Seal digest={g.formation.digest}/>}
        </details>}
      </section>
    </div>
  </div>
}

function Recovery(){
  const {g,actor,name,now,run,busy,people}=useGov()
  const {reviewers=[],voters=[],delayHours}=g.continuity??{}
  const {targets,needed}=recoveryPlan(g)
  const vacant=(g.collective?.board??g.boardSeats??[]).filter((s)=>s.vacant)
  const candidates=people.filter(a=>qualified(g,a.id))
  const reviewer=reviewers.includes(actor.id)
  const voter=voters.includes(actor.id)
  const publisher=actor.roles.includes('publisher')
  const [error,setError]=useState('')
  const form=(action:string,label:string,p?:Petition)=><details key={action}>
    <summary>{label}</summary>
    <form className="gov-stack" onSubmit={async e=>{
      e.preventDefault()
      setError('')
      const el=e.currentTarget
      const data=new FormData(el)
      const cmd:Command={type:'gov.'+action}
      if(p)Object.assign(cmd,{id:p.id,digest:p.digest})
      if(action==='endSeat')Object.assign(cmd,{from:data.get('from'),reason:data.get('reason')})
      if(action==='recover')cmd.successors=data.getAll('successor')
      if(data.has('evidence'))cmd.evidence=evidenceHash(data.get('evidence'))
      if(await run(cmd))el.reset()
      else setError('Could not sign. Review the governance alert above.')
    }}>
      {action==='resign' && <p>Signing immediately ends your board appointment and its owner, director and steward duties. This can freeze board decisions indefinitely if no recovery route survives.</p>}
      {action==='endSeat'&&<>
        <p>Use verified appointment records only. Absence, refusal and failure to vote do not justify ending an appointment. The selected ground will be visible to members.</p>
        <label>Board holder<select name="from" required defaultValue="">
          <option value="">Choose a holder</option>
          {people.filter(a=>a.roles.includes('board')).map(a=><option key={a.id} value={a.id}>{a.name} · {a.id.slice(0,8)}</option>)}
        </select></label>
        <label>Ground<select name="reason" required defaultValue=""><option value="">Choose a verified ground</option>
          <option value="term-end">Appointment expired</option><option value="death">Confirmed death</option>
        </select></label>
      </>}
      {action==='recover' && targets.map((id:string)=><label key={id}>Replacement for {name(id)}
        <select name="successor" required defaultValue="">
          <option value="">Choose a successor</option>
          {candidates.map(a=><option key={a.id} value={a.id}>{a.name} · {a.id.slice(0,8)}</option>)}
        </select>
      </label>)}
      {['resign','recover','certify','contest','endSeat','confirmEnd','disputeEnd'].includes(action)&&<label>Protected record reference · fingerprint only
        <input name="evidence" minLength={3} maxLength={160} required pattern=".*\S.*"/>
      </label>}
      <button disabled={busy} className="gov-strong">Sign · {label}</button>
    </form>
  </details>
  return <section className="gov-card">
    <div className="gov-row"><h2>Board continuity</h2><Status status={needed?'quorum lost':'current'}/></div>
    <p>Only certified vacancies count. Refusal to vote and missed check-ins cannot trigger a change. This route can restore quorum only.</p>
    {g.continuity ? <>
      <Roles label="Independent reviewers" ids={reviewers}/>
      <Roles label="Fallback voters" ids={voters}/>
      <p>Publication requires two independent certifications, {Math.ceil(2*voters.length/3)} supporting votes, all successor acceptances and an independent publisher.</p>
    </>:<p>No recovery route was authorized. A loss of board quorum will freeze affected duties.</p>}
    {!!vacant.length&&<Roles label="Vacated by" ids={vacant.map((s)=>s.actor)}/>}
    {actor.roles.includes('board')&&form('resign','Resign board seat')}
    {reviewer&&form('endSeat','Certify appointment end')}
    {(g.endings??[]).map((p)=>{
      const expired=p.status==='open'&&Date.parse(p.expiresAt)<=Date.parse(now)
      return <article key={p.id} className="gov-stack gov-recovery">
        <div className="gov-row"><h3>Board seat · {name(p.from)}</h3><Status status={expired?'expired':p.status}/></div>
        <p>Reported ground · {title(p.reason)}</p>
        <Seal digest={p.digest}/>
        <Roles label="Certified by" ids={p.certificates.map((c)=>c.actor)}/>
        <small>Expires {date(p.expiresAt)} · Earliest publication {date(p.readyAt)}</small>
        {p.status==='open'&&!expired&&<>
          {reviewer&&!p.certificates.some((c)=>c.actor===actor.id)&&form('confirmEnd','Confirm appointment end',p)}
          {form('disputeEnd','Dispute appointment end',p)}
          {publisher&&p.certificates.length>=2&&Date.parse(p.readyAt)<=Date.parse(now)&&form('closeSeat','End board appointment',p)}
        </>}
      </article>
    })}
    {needed>0 && g.continuity && <>
      <p>Restore {needed} seat{needed===1?'':'s'} under the preauthorized rule. Publication delay · {delayHours} hours.</p>
      {reviewer && (candidates.length>=needed?form('recover','Propose restoration'):<p>Insufficient eligible successors. Pending board powers remain frozen.</p>)}
    </>}
    {error&&<p role="alert">{error}</p>}
    {(g.recoveries??[]).map((p)=>{
      const expired=p.status==='open'&&Date.parse(p.expiresAt)<=Date.parse(now)
      const open=p.status==='open'&&!expired
      return <article key={p.id} className="gov-stack gov-recovery">
        <div className="gov-row"><h3>Board restoration</h3><Status status={expired?'expired':p.status}/></div>
        {p.targets.map((id:string,k:number)=><AssignmentLine key={id} item={{role:'board',from:id,to:p.successors[k]}}/>)}
        <Seal digest={p.digest}/>
        <Roles label="Certified by" ids={p.certificates.map((c)=>c.actor)}/>
        <Roles label="Supported by" ids={p.votes}/>
        <Roles label="Accepted by" ids={p.acceptances}/>
        <small>Expires {date(p.expiresAt)}{p.readyAt&&' · Publish after '+date(p.readyAt)}</small>
        {open&&<>
          {reviewer&&!p.certificates.some((c)=>c.actor===actor.id)&&form('certify','Certify quorum loss',p)}
          {voter&&!p.votes.includes(actor.id)&&form('support','Support restoration',p)}
          {p.successors.includes(actor.id)&&!p.acceptances.includes(actor.id)&&form('acceptSeat','Accept board seat',p)}
          {form('contest','Contest restoration',p)}
          {publisher&&p.certificates.length>=2&&p.votes.length>=Math.ceil(2*voters.length/3)&&p.acceptances.length===p.targets.length&&p.readyAt&&Date.parse(p.readyAt)<=Date.parse(now)&&form('restoreBoard','Publish restoration',p)}
        </>}
      </article>
    })}
  </section>
}

function People() {
  const {people,actor,live,g,name}=useGov()
  const [query,set]=useState('')
  const shown=people.filter(a=>(a.name+' '+a.roles.join(' ')).toLowerCase().includes(query.toLowerCase().trim()))
  return <section className="gov-card">
    <div className="gov-row">
      <h2>Role assignments</h2>
      <input type="search" aria-label="Find people or roles" placeholder="Find people or roles" value={query} onChange={e=>set(e.target.value)}/>
    </div>
    <p>{live?'Signed in as ':'Select a name to switch the simulated participant. You are acting as '}{actor.name}.</p>
    {g.cutovers.length>0 && <details>
      <summary>Appointment changes · {g.cutovers.length}</summary>
      {[...g.cutovers].reverse().map((change)=><div className="gov-line" key={change.roster}>
        <span><b>{title(change.role)} · {name(change.from)} → {change.to?name(change.to):'Vacant'}</b>
          <small>{date(change.at)} · Roster {change.roster} · Authorized by {name(change.actor)}</small></span>
        <Status status={change.to?change.mode:'ended'}/>
      </div>)}
    </details>}
    {!shown.length && <p>No matching assignments.</p>}
    {shown.map(person=><div key={person.id} className="gov-line gov-person">
      <span className="gov-inline"><UserRound size={16}/><Switch id={person.id}/></span>
      <span className="gov-inline">{person.roles.map(role=><span key={role} className="gov-role">{title(role)}</span>)}</span>
    </div>)}
  </section>
}

function Decisions({inquiry}:{inquiry:boolean}) {
  const {g,route,name,actor,open,now,run,busy}=useGov()
  const rows=(inquiry?g.inquiries:g.proposals)
  return <section className="gov-card">
    <div className="gov-row">
      <h2>{inquiry?'Continuity inquiries':'Proposals'} · {rows.length}</h2>
      {!inquiry && actor.kind==='person' && <div className="gov-inline">
        {g.collective && <button onClick={()=>open('slate')}>Replace executive team</button>}
        <button onClick={()=>open('transfer')}>Transfer a role</button>
      </div>}
    </div>
    {inquiry && g.requireHealth && <>
      <div className="gov-row">
        <h3>Approved leave</h3>
        <button onClick={()=>open('leave')}>Request leave</button>
      </div>
      <p>An independent director must approve leave. The holder keeps the duty. Approved leave prevents absence inquiries until the recorded end.</p>
      {(g.leave??[]).filter((l)=>Date.parse(l.until)>Date.parse(now)).map((l,index:number)=>
        <div key={index} className="gov-line"><b>{name(l.actor)} · {title(l.role)}</b><span>Until {date(l.until)}</span>
          {l.approval?<span>Approved by {name(l.approval.actor)}</span>:l.roster!==g.roster||l.version!==g.version?<span>Stale request</span>:actor.roles.includes('director')&&actor.id!==l.actor?
            <button disabled={busy} onClick={()=>run({type:'gov.approveLeave',id:l.id})}>Approve leave</button>:<span>Pending approval</span>}
        </div>)}
    </>}
    <p>{inquiry?'People can request a review of an unanswered duty. A time limit alone never transfers authority.':
      'Review board votes, proposed changes and the final publication decision.'}</p>
    {!rows.length && <div className="gov-blank">
      {inquiry?<ShieldCheck size={28}/>:<Vote size={28}/>}
      <h3>{inquiry?'No inquiries yet':'No proposals yet'}</h3>
      <p>{inquiry?'Open a case to arrange temporary coverage for a specific duty.':'Propose a revision to the active constitution or a permanent transfer of duties.'}</p>
    </div>}
    {rows.map((p)=><button key={p.id} className="gov-history" onClick={()=>route(p.id)}>
      <span>
        <strong>{!('kind' in p)?title(p.role)+' · '+name(p.from):p.title}</strong>
        <small>{!('kind' in p)?'Proposed substitute · '+name(p.to):(p.kind==='transfer'?'Transfer':p.kind==='slate'?'Executive replacement':'Amendment')+' · '+name(p.author)} · {date(p.at)}</small>
      </span>
      <Status status={(p.status==='covered'&&'until' in p&&!!p.until&& Date.parse(p.until)<=Date.parse(now))||(p.status==='open'&&'expiresAt' in p&&!!p.expiresAt&& Date.parse(p.expiresAt)<=Date.parse(now))?'expired':p.status}/><ChevronRight size={16}/>
    </button>)}
  </section>
}

function AssignmentLine({item}:{item:Assignment}) {
  const {name}=useGov()
  return <div className="gov-duty">
    <span className="gov-role">{title(item.role)}</span>
    <strong>{name(item.from)}</strong><ArrowRight size={16}/><strong>{name(item.to)}</strong>
  </div>
}

function Chamber({item,body,seats,totals}:{item:Motion;body:string;seats:Seat[];totals:Totals}) {
  const {actor,busy,open}=useGov()
  const weighted=Boolean(item.chambers)
  const votes=item.votes.filter((v)=>seats.some(s=>s.actor===v.actor))
  const maximum=totals.total??seats.length
  const eligible=item.status==='open' && seats.some(s=>s.actor===actor.id) && !votes.some((v)=>v.actor===actor.id)
  return <section className="gov-card">
    <div className="gov-row">
      <h2>{body==='board'?'Board':'Executive'} vote</h2>
      <Status status={totals.passed?'approved':item.status==='open'?'pending':'closed'}/>
    </div>
    <div className="gov-meter">
      {choices.map(k=><span key={k} className={'gov-'+k}
        style={{width:100*totals[k]/Math.max(1,maximum)+'%'}}/>)}
    </div>
    <div className="gov-inline">{choices.map(k=>
      <span key={k}>{title(k)} <b>{totals[k]}</b></span>)}</div>
    <p>{weighted?'Total weight '+maximum+' · ':''}Quorum {totals.quorum} · {totals.needed} yes votes required · {totals.distinct} / {item.rules.minControllers} independent approvals</p>
    {seats.map(({actor:id,weight})=><div key={id} className="gov-line"><Switch id={id}/>
      <div className="gov-inline">
        {weighted && <small>Weight {weight}</small>}
        <Status status={votes.find((v)=>v.actor===id)?.choice ?? 'pending'}/>
      </div>
    </div>)}
    {eligible && <div className="gov-inline">{choices.map(k=>
      <button key={k} disabled={busy} className={k==='yes'?'gov-strong':''} onClick={()=>open(k)}>{k==='abstain'?'Abstain':'Vote '+k}</button>
    )}</div>}
  </section>
}

function RelatedDuties({role}:{role:string}) {
  const {g}=useGov()
  return g.joint && ['board','publisher'].includes(role)?<p>{role==='board'?'Transferring the board seat also transfers its owner, director and steward duties.':'Transferring publication also transfers registrar duties.'}</p>:null
}
function Terms({item:p,before}:{item:Motion;before?:Rules}) {
  const {name}=useGov()
  if(p.kind==='transfer') {
    if(!p.from||!p.role||!p.to)return <p role="alert">Incomplete role transfer.</p>
    return <><AssignmentLine item={{from:p.from,role:p.role,to:p.to}}/><RelatedDuties role={p.role}/></>
  }
  const previous=p.predecessor
  if(p.kind==='slate' && (!previous||!p.successors))return <p role="alert">Incomplete executive slate.</p>
  if(p.kind==='slate' && previous && p.successors) return <div className="gov-stack">
    <p>The board replaces all executive seats together. Outgoing executives have no veto. Each successor must accept.</p>
    {p.successors.map((id:string,j:number)=><div key={id} className="gov-duty">
      <span className="gov-role">Seat {j+1}</span>
      <strong>{name(previous.executives[j].actor)}</strong><ArrowRight size={16}/><strong>{name(id)}</strong>
    </div>)}
  </div>
  return <>
    {p.charter ? <Summary rules={p.charter} before={before}/> : <p role="alert">Missing charter.</p>}
    {p.kind==='paired' && <p>Publication delay · {previous?.delayHours} → {p.delayHours} hours. The board and executive council must approve separately under the current rules.</p>}
  </>
}

function Proposal({item:p}:{item:Motion}) {
  const {g,actor,busy,name,open,people,run,now,live}=useGov()
  const totals: Totals | {chambers:Record<string,Totals>;passed:boolean}=tally(g,p)
  const expired=p.expiresAt && Date.parse(p.expiresAt)<=Date.parse(now)
  const current=p.status==='open' && !expired
  const office=p.kind==='transfer'&&p.role==='publisher'?'director':'publisher'
  const publisher=people.filter(a=>a.roles.includes(office) &&
    !people.some(b=>[p.author,...(p.kind==='transfer'?[p.from,p.to]:p.kind==='slate'?p.successors??[]:[]),...(p.chambers?p.eligible:[])].includes(b.id)&&b.controller===a.controller))
  const previous=g.history.find((v)=>v.version===p.version)
  const successors:string[]=p.kind==='transfer'&&p.to?[p.to]:p.kind==='slate'?p.successors??[]:[]
  const waiting=p.readyAt && Date.parse(now)<Date.parse(p.readyAt)
  const ready=totals.passed && (!successors.length||p.accepted)
  const labels:Record<string,string>={transfer:'Role transfer',amend:'Charter amendment',slate:'Executive replacement',paired:'Joint amendment'}
  return <div className="gov-columns">
    <section className="gov-card">
      <div className="gov-row">
        <span className="gov-overline">{labels[p.kind]} · v{p.version}</span>
        <Status status={expired&&p.status==='open'?'expired':p.status}/>
      </div>
      <h2>{p.title}</h2>
      <p>Proposed by {name(p.author)} · {date(p.at)}</p>
      <Terms item={p} before={previous?.charter}/>
      <Seal digest={p.digest}/>
      {p.activation && <p>Activated by {name(p.activation.actor)} · {date(p.activation.at)}</p>}
      {successors.map(id=>{
        const accepted=p.accepted||p.acceptances?.some((r)=>r.actor===id)
        return <div className="gov-line" key={id}>
          <Switch id={id}/>
          {current && !accepted && actor.id===id?
            <button disabled={busy} onClick={()=>run({type:'gov.accept',id:p.id,digest:p.digest})}>Accept role</button>:
            <Status status={accepted?'accepted':'pending'}/>}
        </div>
      })}
      {p.dispute && <p>Disputed by {name(p.dispute.actor)} · {p.dispute.evidence}</p>}
      {current && <div className="gov-stack">
        <h3>Publication</h3>
        {p.expiresAt && <small>Expires {date(p.expiresAt)}</small>}
        {p.readyAt && <div className="gov-inline"><Clock3 size={16}/>Earliest activation · {date(p.readyAt)}</div>}
        {!ready ? <p>Waiting for approval{successors.length&&!p.accepted?' and successor acceptance':''}.</p>:
          waiting ? live?<p>The publication delay is still in effect.</p>:<button disabled={busy} onClick={()=>run({type:'session.advance',hours:Math.ceil((Date.parse(p.readyAt??now)-Date.parse(now))/3600000)})}>Advance simulation to activation</button>:
          publisher.some(a=>a.id===actor.id)?
            <button disabled={busy} className="gov-strong" onClick={()=>open('activate')}><BadgeCheck size={16}/>Review & activate</button>:
            <Roles label={'Independent '+office} ids={publisher.map(a=>a.id)}/>}
        {p.chambers && actor.kind==='person' && <button onClick={()=>open('dispute')}>Dispute electorate</button>}
      </div>}
    </section>
    <div className="gov-stack">
      {'chambers' in totals?Object.entries(p.chambers??{}).map(([body,seats])=>
        <Chamber key={body} item={expired?{...p,status:'expired'}:p} body={body} seats={seats} totals={totals.chambers[body]}/>):
        <Chamber item={p} body="board" seats={p.eligible.map((actor:string)=>({actor}))} totals={totals}/>}
    </div>
  </div>
}

function Inquiry({item:i}:{item:Review}) {
  const {actor,people,name,now,busy,run,open,live,g}=useGov()
  const excluded=new Set(people.filter(a=>a.id===i.from||a.id===i.to).map(a=>a.controller))
  const suitable=people.filter(a=>!excluded.has(a.controller))
  const directors=suitable.filter(a=>a.roles.includes('director')).map(a=>a.id)
  const fresh=i.attestations.filter((a)=>!g.requireHealth||Date.parse(now)-Date.parse(a.at)<86400000)
  const attesters=suitable.filter(a=>a.roles.includes('board')&&!fresh.some((e)=>e.actor===a.id)).map(a=>a.id)
  const notifiers=suitable.filter(a=>a.roles.some(s=>s==='board'||s==='director')&&!i.notices.some((e)=>e.actor===a.id)).map(a=>a.id)
  const active=i.status==='open'
  const due=Boolean(i.due && Date.parse(now)>=Date.parse(i.due) && (!g.requireHealth||healthComplete(i)))
  const expired=i.status==='covered' && !!i.until && Date.parse(i.until)<=Date.parse(now)
  const certifiers=directors.filter(id=>fresh.filter((a)=>a.actor!==id).length>=2)
  const coverReady=due && certifiers.length>0 && i.accepted
  return <div className="gov-columns">
    <div className="gov-stack">
      <section className="gov-card">
        <div className="gov-row"><h2>Temporary coverage</h2><Status status={expired?'expired':i.status}/></div>
        <AssignmentLine item={i}/>
        <p>{i.reason}</p>
        <small>Opened by {name(i.author)} · {date(i.at)}</small>
        <Seal digest={i.digest}/>
        {[i.appointment,i.restoration,i.challenge,i.response].filter(r=>r!==undefined).map((r,index:number)=>
          <small key={index}>{name(r.actor)} · {date(r.at)}{r.evidence && ' · '+r.evidence}</small>)}
        {i.until && <p>Acting term ends {date(i.until)}. Return requires a separate decision.</p>}
        {(active || i.status==='challenged') && <div className="gov-inline">
          {actor.id===i.from?<button onClick={()=>open('respond')}>Confirm availability</button>:<Roles ids={[i.from]} label="Incumbent"/>}
          {active && actor.kind==='person' && <button onClick={()=>open('challenge')}>Challenge inquiry</button>}
        </div>}
        {i.status==='challenged' && <p>Transfer blocked pending independent review.</p>}
      </section>
      <section className="gov-card">
        <h2>Notice and response</h2>
        {g.requireHealth&&<p>Refresh the workspace to check elapsed time and current authority before signing.</p>}
        <p>Each route must be verified by a different participant. Delivery starts the response window.</p>
        {['mail','phone'].map(channel=>{
          const receipt=i.notices.find((n)=>n.channel===channel)
          return <div className="gov-line" key={channel}>
            <span>{title(channel)}{receipt && <small>{date(receipt.at)} · {name(receipt.actor)} · {receipt.evidence}</small>}</span>
            {receipt ? <Status status="delivered"/>:active && notifiers.includes(actor.id)?
              <button onClick={()=>open(channel)}>Record delivery</button>:<Status status="pending"/>}
          </div>
        })}
        {active && !notifiers.includes(actor.id)&&i.notices.length<2&&<Roles label="Notice officers" ids={notifiers}/>}
        {i.due && <div className="gov-inline"><Clock3 size={16}/>{g.requireHealth?'Earliest response deadline':'Response deadline'} · {date(i.due)}</div>}
        {!live && i.due && !due && active && <button disabled={busy} onClick={()=>run({type:'session.advance',hours:Math.ceil((Date.parse(i.due??now)-Date.parse(now))/3600000)})}>Advance simulation to deadline</button>}
        {g.requireHealth && i.notices.length===2 && <>
          <h3>Verified service time</h3>
          <p>Only certified time with working clock, identity, delivery and response services counts toward the {i.rules.noticeHours}-hour window. Outages and gaps are excluded.</p>
          {(i.health??[]).map((span,j:number)=><p key={j}>Healthy · {date(span.start)} to {date(span.end)} · {name(span.actor)}</p>)}
          {active && directors.includes(actor.id) && <button onClick={()=>open('health')}>Certify healthy interval</button>}
        </>}
        {i.outages?.map((o,j:number)=><p key={j}>Outage · {date(o.start)} to {date(o.end)}</p>)}
        {active && (i.due||g.requireHealth) && directors.includes(actor.id) && <button onClick={()=>open('outage')}>Record service outage</button>}
      </section>
    </div>
    <div className="gov-stack">
      <section className="gov-card">
        <h2>Independent findings</h2>
        <p>Two board members must provide separate sources after the response window.{g.requireHealth&&' Findings expire after 24 hours. An independent director must authorize coverage.'}</p>
        {i.attestations.map((ev)=><div className="gov-line" key={ev.actor+ev.at}>
          <b>{name(ev.actor)}</b><small>{date(ev.at)} · {ev.evidence}{!fresh.includes(ev)&&' · expired'}</small>
        </div>)}
        {active && due && !certifiers.length && (attesters.includes(actor.id)?
          <button onClick={()=>open('attest')}>Record finding</button>:<Roles label="Board members" ids={attesters}/>)}
      </section>
      <section className="gov-card">
        <h2>Acting appointment</h2>
        {i.accepted ? <div className="gov-inline"><Check size={16}/>Accepted by {name(i.to)}</div>:active && (actor.id===i.to ?
          <button disabled={busy} onClick={()=>run({type:'gov.accept',id:i.id})}>Accept acting duty</button>:
          <Roles label="Awaiting acceptance" ids={[i.to]}/>)}
        {active && !coverReady && <p>Coverage requires acceptance and both findings. Time alone never transfers a duty.</p>}
        {(active && coverReady || i.status==='covered') && ((active?certifiers:directors).includes(actor.id)?
          <button className="gov-strong" onClick={()=>open(active?'cover':'restore')}>{active?'Authorize coverage':'Restore incumbent'}</button>:
          <Roles label="Appointing officer" ids={active?certifiers:directors}/>)}
      </section>
    </div>
  </div>
}

const titles:Record<string,string>={
  leave:'Request leave',health:'Certify healthy interval',slate:'Replace executive team',dispute:'Dispute electorate',transfer:'Propose a role transfer',amend:'Propose an amendment',inquire:'Open an inquiry',found:'Revise founding terms',
  consent:'Sign founding agreement',withdraw:'Withdraw consent',constitute:'Form organization',
  activate:'Activate proposal',attest:'Record a finding',mail:'Record mail delivery',phone:'Record phone delivery',
  challenge:'Challenge inquiry',respond:'Confirm availability',cover:'Authorize acting coverage',restore:'Restore incumbent',
  yes:'Vote yes',no:'Vote no',abstain:'Abstain',outage:'Record service outage'
}
function formationRoster(packet:unknown){
  if(!packet || typeof packet!=='object' || !('roster' in packet) || !Array.isArray(packet.roster))return []
  return packet.roster.filter((member:unknown):member is Pick<Actor,'id'|'kind'|'roles'>=>
    !!member && typeof member==='object' && 'id' in member && typeof member.id==='string'
    && 'kind' in member && typeof member.kind==='string'
    && 'roles' in member && Array.isArray(member.roles) && member.roles.every(role=>typeof role==='string'))
}

function ActionDialog({kind,item,error}:{kind:string;item:Motion|Review|undefined;error:string}) {
  const {g,people,actor,busy,run,route,open,name,live,now}=useGov()
  const ref=useRef<HTMLDialogElement>(null)
  const [charter,setCharter]=useState<Rules>(g.charter)
  const [from,setFrom]=useState(live ? actor.id : people.find(a=>a.id==='june')?.id || people[0]?.id)
  const source=people.find(a=>a.id===from)
  const heldRoles=source?[...source.roles]:[]
  if(kind==='transfer'&&g.joint&&(g.collective?.board??g.boardSeats??[]).some((s)=>s.vacant&&s.actor===source?.id))heldRoles.push('board')
  const roles=heldRoles.filter(r=>!(g.joint && ['owner','steward','director','registrar'].includes(r)) && r!=='executive' && (!live||(r!=='member' && (r!=='owner'||g.collective))) && (kind==='transfer'||!protectedRoles.includes(r))) ?? []
  const [selection,select]=useState('')
  const role=roles.includes(selection)?selection:roles[0]
  const eligible=people.filter(a=>(!['publisher','board'].includes(role)||!g.joint||qualified(g,a.id)) && a.controller!==source?.controller && !a.roles.includes(role)
    && !(g.collective && ['board','publisher'].includes(role) && a.roles.some(r=>['board','publisher','executive'].includes(r))))
  const candidates=people.filter(a=>(!g.joint||qualified(g,a.id))&&!a.roles.some(r=>['board','publisher','executive'].includes(r)))
  const [to,setTo]=useState(live?'':'sol')
  const successor=eligible.find(a=>a.id===to)?.id||eligible[0]?.id
  const target=kind==='transfer'||kind==='inquire'
  const voting=['yes','no','abstain'].includes(kind)
  const formation=['consent','withdraw','constitute'].includes(kind)
  const authority=kind==='transfer' && role==='publisher'?'director':'publisher'
  const conflicts=people.filter(a=>a.id===actor.id || (target && (a.id===from || a.id===successor)))
  const noAuthority=(kind==='transfer'||kind==='amend'||kind==='slate') && !people.some(a=>
    a.roles.includes(authority) && !conflicts.some(b=>a.controller===b.controller))
  const evidence=['mail','phone','attest','cover','restore','challenge','outage','health'].includes(kind)
  const notice=kind==='mail'||kind==='phone'
  const [seen] = useState(()=>({id:actor.id,digest:formation?g.formation.digest:item?.digest,version:g.version}))
  const stale=seen.id!==actor.id || seen.version!==g.version || seen.digest!==(formation?g.formation.digest:item?.digest)
  useEffect(()=>{
    const d=ref.current!
    d.showModal()
    return ()=>d.close()
  },[])
  const close=()=>{if(!busy) open('')}
  async function submit(e:React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if(stale||busy) return
    const form=new FormData(e.currentTarget)
    const id=crypto.randomUUID()
    const parts={from,role,to:successor}
    let cmd:Command={type:'gov.'+kind}
    if(kind==='found') cmd={...cmd,name:form.get('name'),charter}
    else if(formation) cmd.digest=seen.digest
    else if(kind==='amend' && g.collective) cmd={type:'gov.propose',kind:'paired',id,title:form.get('title'),charter,delayHours:Number(form.get('delayHours'))}
    else if(kind==='slate') cmd={type:'gov.propose',kind,id,title:form.get('title'),successors:form.getAll('successor')}
    else if(kind==='dispute') cmd={type:'gov.dispute',id:item?.id,digest:seen.digest,evidence:form.get('evidence')}
    else if(kind==='transfer'||kind==='amend') cmd={type:'gov.propose',kind,title:form.get('title'),id,...(target?parts:{charter})}
    else if(kind==='leave') cmd={...cmd,role:form.get('role'),until:new Date(String(form.get('until'))).toISOString(),evidence:form.get('evidence')}
    else if(kind==='inquire') cmd={...cmd,...parts,id,reason:form.get('reason')}
    else if(voting) cmd={type:'gov.vote',choice:kind,id:item?.id,digest:seen.digest}
    else if(kind==='activate') cmd={...cmd,id:item?.id,digest:seen.digest}
    else {
      cmd={type:notice?'gov.notice':'gov.'+kind,id:item?.id}
      if(evidence) cmd.evidence=form.get('evidence')
      if(notice) cmd.channel=kind
      if(kind==='outage'||kind==='health'){
        cmd.start=new Date(String(form.get('start'))).toISOString()
        cmd.end=new Date(String(form.get('end'))).toISOString()
      }
    }
    if(live && typeof cmd.evidence==='string' && cmd.evidence) {
      if(cmd.evidence.trim().length<3){
        const field=e.currentTarget.elements.namedItem('evidence') as HTMLTextAreaElement
        field.setCustomValidity('Enter a reference of at least three characters.')
        field.reportValidity()
        field.oninput=()=>field.setCustomValidity('')
        return
      }
      cmd.evidence=evidenceHash(cmd.evidence)
    }
    if(await run(cmd)) {
      open('')
      if(cmd.type==='gov.propose'||kind==='inquire') route(id)
    }
  }
  return <dialog className="gov-dialog" aria-labelledby="gov-title" ref={ref} onCancel={e=>{e.preventDefault();close()}}>
    <form onSubmit={submit} className="gov-stack">
      <div className="gov-row">
        <h2 id="gov-title">{titles[kind]}</h2>
        <button type="button" aria-label="Close" onClick={close}><X size={16}/></button>
      </div>
      <div className="gov-muted">{live?'Signing as':'Acting as'} {actor.name}{!live&&' · simulation'}</div>
      {kind==='found' && <label>Organization name<input name="name" defaultValue={g.name} minLength={3} maxLength={160} required/></label>}
      {(kind==='transfer'||kind==='amend'||kind==='slate') && <label>Proposal title<input name="title" minLength={3} maxLength={160} required/></label>}
      {(kind==='amend'||kind==='found') && <RulesForm value={charter} change={setCharter}/>}
      {g.collective && kind==='amend' && <>
        <label>Publication delay (hours)<input type="number" required name="delayHours" min={1} max={168} defaultValue={g.collective.delayHours}/></label>
        <p>Board and executive votes are counted separately. The existing delay applies to this amendment.</p>
      </>}
      {kind==='slate' && g.collective && <>
        <p>Replace all executive appointments in one board decision. Each incoming executive must accept before publication.</p>
        {g.collective.executives.map((seat,index:number)=>
          <label key={seat.actor}>Replace {name(seat.actor)} · weight {seat.weight}
            <select name="successor" required defaultValue={candidates[index]?.id??''}>
              <option value="">Choose a successor</option>
              {candidates.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
          </label>)}
      </>}
      {kind==='dispute' && item && 'kind' in item && <>
        <strong>{item.title}</strong><code>{seen.digest}</code>
        <p>This closes the proposal. A corrected electorate requires a new proposal.</p>
        <label>Evidence reference<textarea name="evidence" required minLength={3} maxLength={160}/></label>
      </>}
      {kind==='found' && <p>Saving creates a new packet. All founders must sign again.</p>}
      {target && <>
        <label>Current holder<select required value={from} onChange={e=>{setFrom(e.target.value);select('')}}>
          {people.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}
        </select></label>
        <label>Duty<select required value={role||''} onChange={e=>select(e.target.value)}>
          {roles.map(r=><option key={r} value={r}>{title(r)}</option>)}
        </select></label>
        <label>{kind==='inquire'?'Proposed substitute':'Successor'}<select required value={successor||''} onChange={e=>setTo(e.target.value)}>
          {eligible.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}
        </select></label>
        {(!role||!successor) && <p>No available appointment for this selection.</p>}
      </>}
      {kind==='transfer'&&<RelatedDuties role={role}/>}
      {kind==='inquire' && <label>Service impact<textarea name="reason" minLength={3} maxLength={160} required placeholder="Describe the duty that needs coverage. Omit private details."/></label>}
      {formation && <>
        <strong>{g.name}</strong><Summary rules={g.charter}/>
        {g.collective && <div className="gov-stack">
          <strong>Initial voting weights · {g.collective.delayHours} h publication delay</strong>
          {(['board','executives'] as const).map(key=><span key={key}>{title(key)} · {g.collective?.[key].map((s)=>name(s.actor)+' ('+s.weight+')').join(', ')}</span>)}
        </div>}
        <small>Founders · {g.formation.founders.map(name).join(', ')}</small>
        <details><summary>Initial role assignments</summary>
          {formationRoster(g.formation.packet).map(a=><div key={a.id} className="gov-line">
            <b>{name(a.id)} · {a.kind}</b><span>{a.roles.join(', ')}</span>
          </div>)}
        </details>
        <code>{seen.digest}</code>
        {kind==='withdraw'&& <p>This will require every founder to sign a new packet.</p>}
      </>}
      {(voting||kind==='activate') && item && 'kind' in item && <>
        <strong>{item.title}</strong>
        <Terms item={item} before={g.charter}/>
        <code>{seen.digest}</code>
        <p>{voting?'This records your ballot once against the selected proposal.':
          'Activating the reviewed change takes effect immediately. Affected pending decisions will require another review.'}</p>
      </>}
      {kind==='leave' && <>
        <label>Duty<select name="role" required defaultValue=""><option value="">Choose a duty</option>
          {actor.roles.filter(r=>!protectedRoles.includes(r)).map(r=><option key={r} value={r}>{title(r)}</option>)}
        </select></label>
        <label>Leave ends in your local time<input name="until" type="datetime-local" required/></label>
        <label>Approval reference<input required name="evidence" minLength={3} maxLength={160}/></label>
        <p>Do not enter personal details. Your request needs independent approval.</p>
      </>}
      {kind==='respond' && <p>This closes the inquiry and confirms you are available to perform your duty.</p>}
      {evidence && item && !('kind' in item) && <>
        <AssignmentLine item={item}/>
        {(kind==='outage'||kind==='health') && <>
          <p>{kind==='health'?'Confirm that all four services were healthy throughout this interval.':'Choose the affected past interval.'} Times use your local time zone.</p>
          <div className="gov-fields">
            <label>From<input type="datetime-local" name="start" step="any" required defaultValue={kind==='health'?localTime(item.health?.at(-1)?.end??item.notices.at(-1)?.at??now):undefined}/></label>
            <label>Until<input type="datetime-local" name="end" step="any" required defaultValue={localTime(now)}/></label>
          </div>
        </>}
        <label>{notice?'Delivery receipt':kind==='attest'?'Independent evidence reference':'Decision evidence'}
          <textarea name="evidence" minLength={3} maxLength={160} required placeholder={live?"Reference supporting evidence and omit private details.":"Use a synthetic reference. Do not enter personal information."}/>
        </label>
      </>}
      {live&&(evidence||kind==='leave'||kind==='dispute')&&<p>Use an opaque reference to the protected record. Only its fingerprint is saved in the shared history.</p>}
      {noAuthority && <div role="alert">No independent {authority} can activate this proposal with the current assignments. Choose independent participants or ask another member to propose this change.</div>}
      {stale && <div role="alert">The reviewed version or actor changed. Close and reopen this action.</div>}
      {error && <div role="alert">{error}</div>}
      <div className="gov-inline gov-actions">
        <button type="button" onClick={close}>Cancel</button>
        <button type="submit" className="gov-strong" disabled={busy||stale||(target&&(!role||!successor))}>{titles[kind]}</button>
      </div>
    </form>
  </dialog>
}

export default function Governance({state,send,navigate}:GovernanceProps) {
  const {governance:g,actor,now}=state
  const people:Actor[]=state.actors.filter((a:Actor)=>a.kind==='person')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const id=window.location.hash.split('/')[2]
  const [dialog,setDialog]=useState({kind:'',id})
  const modal=id===dialog.id?dialog.kind:''
  const proposal=g.proposals.find((p)=>p.id===id)
  const inquiry=g.inquiries.find((i)=>i.id===id)
  const tab=proposal?'proposals':inquiry?'succession':tabs.some(([key])=>key===id)?id:'charter'
  const action=tab==='people'?'transfer':tab==='succession'?'inquire':'amend'
  const open=(kind:string)=>{setError('');setDialog({kind,id})}
  const route=(key:string)=>{open('');navigate('governance',key)}
  async function run(command:Command) {
    if(busy) return false
    setError('')
    setBusy(true)
    try {
      await send(command)
      return true
    } catch(err) {
      setError(err instanceof Error ? err.message : String(err))
      return false
    } finally {
      setBusy(false)
    }
  }
  useEffect(()=>{setDialog({kind:'',id});setError('')},[id])
  return <Context.Provider value={{live:!!state.live,g,people,actor,now,busy,run,open,route,
    name:id=>people.find(a=>a.id===id)?.name || id}}>
    <div className="gov gov-stack">
      <div className="gov-row">
        <h1>Governance</h1>
        {g.formed && !proposal && !inquiry && actor.kind==='person' &&
          <button className="gov-strong" onClick={()=>open(action)}><Plus size={16}/>{titles[action]}</button>}
      </div>
      {g.formed && <nav className="gov-nav" aria-label="Governance">
        {tabs.map(([key,label,Icon])=>
          <button key={key} aria-current={key===tab?'page':undefined} onClick={()=>route(key)}>
            <Icon size={16}/>{label}
          </button>)}
      </nav>}
      {error && !modal && <div role="alert">{error}</div>}
      {(proposal||inquiry)&&<button className="gov-ghost" onClick={()=>route(tab)}>← Back to {tab}</button>}
      {!g.formed ? <Founding/> : proposal ? <Proposal item={proposal}/> : inquiry ? <Inquiry item={inquiry}/> :
        tab==='charter' ? <Constitution/> : tab==='people' ? <People/> : <Decisions inquiry={tab==='succession'}/>}
      {modal && <ActionDialog key={modal} kind={modal} item={proposal||inquiry} error={error}/>}
    </div>
  </Context.Provider>
}
