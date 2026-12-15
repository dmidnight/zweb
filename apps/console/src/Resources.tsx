import {errorMessage} from './errors'
import {useEffect, useRef, useState, type ReactNode, type FormEvent} from 'react'
import {ArrowRight, Check, Database, Plus, ShieldCheck, X} from 'lucide-react'
import {latest, frozen} from '../../../packages/resources/index.ts'
import type {Actor as Principal,Command} from '../../../packages/types.ts'
import {blocked as exposed, type LiveAccount as Account, type LiveResources as ResourceState} from '../../../packages/resources/live.ts'
import './resources.css'

const balances=['available','held','consumed','retired'] as const
type Actor=Principal&{name:string}
type Props={
 state:{actor:Actor,actors:Actor[],now:string,live:boolean,resources:ResourceState},
 send:(cmd:Command)=>Promise<unknown>
}
function fieldsOf(form:HTMLFormElement):Record<string,string>{
 return Object.fromEntries(Array.from(new FormData(form),([key,value])=>[key,String(value)]))
}

function Dialog({title,close,children}:{title:string,close:()=>void,children:ReactNode}) {
  const dialog=useRef<HTMLDialogElement>(null)
  useEffect(()=>{dialog.current?.showModal();return ()=>dialog.current?.close()},[])
  return <dialog className="rs-dialog" ref={dialog} onCancel={close} aria-label={title}>
    <div className="rs-line"><h2>{title}</h2><button type="button" className="btn small" aria-label="Close" onClick={close}><X size={16}/></button></div>
    {children}
  </dialog>
}
const date=(s:string)=>new Date(s).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})
const labels:Record<string,string>={held:'Reserved',requested:'Awaiting approval',sent:'Awaiting receipt',settled:'Settled',cancelled:'Cancelled'}

function Controls({state,send,account:a}:Props&{account?:Account}){
 const [open,toggle]=useState(false)
 const [busy,lock]=useState(false)
 const [error,report]=useState('')
 const m=a?.mandate
 if(!state.actor.roles.includes('owner'))return null
 const candidates=(role:string)=>state.actors.filter((p)=>p.roles.includes(role)&&p.controller!==state.actor.controller)
 function officer(label:string,name:string,role:string,initial?:string){
  return <label>{label}<select name={name} defaultValue={initial||''} required={name!=='second'}>
    <option value="">{name==='second'?'None':'Select '+role}</option>
    {candidates(role).map((p)=><option value={p.id} key={p.id}>{p.name} · {p.id.slice(0,8)}</option>)}
   </select></label>
 }
 async function submit(e:FormEvent<HTMLFormElement>){
  e.preventDefault()
  if(busy)return
  lock(true);report('')
  try{
   const fields=fieldsOf(e.currentTarget)
   if(!a){
    fields.endsAt=new Date(fields.endsAt).toISOString()
   }
   await send({type:'resource.'+(a?'mandate':'register'),...(a?{accountId:a.id}:{}),...fields,...(!a?{issued:Number(fields.issued)}:{}),
     hours:Number(fields.hours),freshness:Number(fields.freshness)})
   toggle(false)
  }catch(e){report(errorMessage(e))}
  finally{lock(false)}
 }
 const title=a?'Replace controls':'Register account'
 return <><button className="btn" onClick={()=>toggle(true)}>{title}</button>
 {open&&<Dialog title={title} close={()=>toggle(false)}>
   <form className="stack" onSubmit={submit}>
    <small>Enroll a separate oracle, custodian and reconciler in Members before registering. No funds move through this form.</small>
    {!a&&<>
      <label>Account name<input required name="name" maxLength={100}/></label>
      <label>Unit<select name="unit"><option value="USD">USD cents</option><option>seconds</option><option>byte-hours</option></select></label>
      <label>Allocation ceiling in whole units<input name="issued" type="number" min="1" max="1000000000000" required/></label>
      <label>End of allocation (local time)<input name="endsAt" type="datetime-local" required/></label>
    </>}
    <label>Authorized uses and restrictions<input required name="scope" defaultValue={m?.scope}/></label>
    {officer('Balance source','source','oracle',m?.sources[0])}
    {officer('Required corroborating source (optional)','second','oracle',m?.sources[1])}
    {officer('Custodian','custodian','custodian',m?.custodian)}
    {officer('Emergency reconciler','emergency','reconciler',m?.emergency)}
    <label>Direct access revocation method<input required name="method" defaultValue={m?.method}/></label>
    <label>Alternate freeze route<input required name="freezeRoute" defaultValue={m?.freezeRoute}/></label>
    <label>Removal deadline in hours<input type="number" required min="1" max="720" name="hours" defaultValue={m?.hours||24}/></label>
    <label>Statement freshness in hours<input type="number" required min="1" max="168" name="freshness" defaultValue={m?.freshness||24}/></label>
    <label>Authorization evidence reference<input required name="evidence"/></label>
    {error&&<p role="alert">{error}</p>}
    <button className="btn primary" disabled={busy}>Sign controls</button>
   </form>
 </Dialog>}</>
}

function Exposure({a,state,send}:Props&{a:Account}){
 const [error,report]=useState('')
 const [busy,lock]=useState(false)
 const m=a.mandate
 return <section className="card rs-card stack">
   <div className="rs-line"><h2>Custody controls · v{m.version}</h2><Controls state={state} send={send} account={a}/></div>
   <small>{m.scope} · period ends {date(a.endsAt)} · {m.sources.length} required source(s)</small>
   <details><summary>Account and external controls</summary><small>Account {a.id} · Custodian {m.custodian} · Emergency contact {m.emergency}</small><small>{m.method} · {m.freezeRoute}</small></details>
   {a.cutoffs.filter((c)=>!c.confirmed).map((c)=>{
    const overdue=Date.parse(state.now)>=Date.parse(c.deadline)
    return <form key={c.mandate} className="stack" onSubmit={async e=>{
      e.preventDefault();report('');lock(true)
      const fields=fieldsOf(e.currentTarget)
      try{await send({type:'resource.confirm',accountId:a.id,digest:c.mandate,...fields})}
      catch(e){report(errorMessage(e))}
      finally{lock(false)}
    }}>
      <b className="rs-warning">Dispatch blocked · external access may remain for {c.custodian}</b>
      <small>{c.method} · Due {date(c.deadline)}</small>
      {overdue&&<b>Escalate now · Request freeze via {c.freezeRoute}</b>}
      {m.digest===c.mandate?<small>Replace the custodian before confirming removal.</small>:state.actor.roles.includes('reconciler')&&<>
        {overdue&&<label>Freeze escalation reference<input name="escalation" required/></label>}
        <label>Evidence of external revocation<input name="evidence" required/></label>
        <button disabled={busy} className="btn">Sign independent confirmation</button>
      </>}
    </form>
   })}
   {error&&<p role="alert">{error}</p>}
 </section>
}

export default function Resources({state,send}:Props) {
 if(!state.resources?.accounts?.length)return <div className="rs-root stack"><h1>Treasury</h1><section className="card rs-card stack">
  <h2>No accounts</h2><p>Owners can register allocation ceilings. Independent signed statements establish backing before any reservation. The journal records directions to custodians and receipts. It cannot initiate bank or blockchain transfers.</p>
  <Controls state={state} send={send}/>
 </section></div>
 return <Ledger state={state} send={send}/>
}
function Ledger({state,send}:Props) {
  const {actor,actors,now,live}=state
  const {accounts,orders,journal,receipts}=state.resources
  const [selected,setSelected]=useState(accounts[0].id)
  const [mode,setMode]=useState('')
  const [target,setTarget]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [kind,setKind]=useState('final')
  const a=accounts.find(x=>x.id===selected)??accounts[0]
  const usd=a.unit==='USD'
  const display=(value:number)=>usd?(value/100).toLocaleString('en-US',{style:'currency',currency:'USD'}):value.toLocaleString()+' '+a.unit
  const value=(n:number)=>usd?(n/100).toFixed(2):n
  const amount=(n:string|number)=>usd?Math.round(Number(n)*100):Number(n)
  const unit=a.unit
  const last=latest(a,now)
  const statement=!live||last?.mandate===a.mandate.digest?last:null
  const blocked=frozen(a)||a.closed||live&&(exposed(a)||Date.parse(now)>=Date.parse(a.endsAt))
  const person=(id:string)=>actors.find((p)=>p.id===id)?.name??id
  const pending=orders.filter((o)=>o.accountId===a.id)
  const order=pending.find((o)=>o.id===target)
  const entries=journal.filter((j)=>j.accountId===a.id)
  const users=(role:string,excluded:(string|undefined)[]=[])=>actors.filter((u)=>u.roles.includes(role)&&!excluded.includes(u.controller))
  const options=(role:string,excluded:(string|undefined)[]=[])=>users(role,excluded).filter((x)=>x.kind==='person')
  const open=(name:string,id='')=>{setMode(name);setTarget(id);setError('');setKind('final')}
  async function run(command:Command) {
    if(busy) return
    setBusy(true);setError('')
    try {await send(command);open('')}
    catch(e) {setError(e instanceof Error?e.message:String(e))}
    finally {setBusy(false)}
  }
  function action(label:string,candidates:Actor[],perform:()=>void,primary=false) {
    if(!candidates.length) return <span className="rs-warning">No eligible participant</span>
    if(live&&!candidates.some(p=>p.id===actor.id))return <small>Waiting for {candidates.map(p=>p.name).join(', ')}</small>
    if(!candidates.some(p=>p.id===actor.id)) return <button className="btn small" disabled={busy} onClick={()=>run({type:'session.select',actorId:candidates[0].id})}>Switch to {candidates[0].name} <ArrowRight size={14}/></button>
    return <button className={'btn small'+(primary?' primary':'')} disabled={busy} onClick={perform}>{label}</button>
  }
  function submit(e:FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const payload=fieldsOf(e.currentTarget)
    const cmd:Command={type:'resource.'+mode,accountId:a.id,...payload}
    if(mode==='request') cmd.maximum=amount(payload.maximum)
    if(mode==='observe') Object.assign(cmd,{sequence:a.sequence+1,amount:amount(payload.amount)})
    if(mode==='approve'||mode==='dispatch'){
      const digest=mode==='approve'?order?.digest:order?.approval?.digest
      if(!digest){setError('Order changed. Refresh and review.');return}
      cmd.digest=digest
    }
    if(mode==='receipt') Object.assign(cmd,{amount:amount(payload.amount),fee:amount(payload.fee??0)})
    if(mode==='renew')Object.assign(cmd,{issued:amount(payload.issued),endsAt:new Date(payload.endsAt).toISOString()})
    if(mode==='resolve') cmd.incidentId=target
    else if(target) cmd.orderId=target
    run(cmd)
  }
  function numberField(name:string,label:string,base:number,positive=false) {
    return <label>{label} ({unit})<input key={name+base} name={name} required type="number" min={positive?(usd?0.01:1):0} step={usd?'0.01':'1'} defaultValue={value(base)}/></label>
  }
  const titles:Record<string,string>={request:'Request allocation',observe:'Report available backing',approve:'Approve and reserve',dispatch:live?'Sign custody instruction':'Dispatch locally',cancel:'Cancel request',receipt:'Record provider receipt',resolve:'Resolve discrepancy',close:'Close allocation',renew:'Renew allocation'}
  const alert=error&&<p role="alert" className="rs-warning">{error}</p>
  return <div className="rs-root stack">
    <div className="page-head">
      <div><h1>Treasury</h1><span className="muted">{live?'Signed allocation journal · external custody':'Local ledger · simulated providers and transfers'}</span></div>
      {live&&<Controls state={state} send={send}/>}
      {!blocked&&action('New request',options('buyer'),()=>open('request'),true)}
    </div>
    <div className="rs-tabs">{accounts.map((item)=><button key={item.id} aria-pressed={selected===item.id}
      onClick={()=>{setSelected(item.id);setError('')}}>{item.name}</button>)}</div>
    {!mode&&alert}
    {live&&<Exposure a={a} state={state} send={send}/>}
    <section className="rs-card card">
      <div className="rs-line"><div><span className="eyebrow">Available</span><div className="rs-balance">{display(a.available)}</div></div>
        <div className="rs-right"><strong>{display(a.issued)}</strong><small>Cumulative issued · period {a.period}</small></div></div>
      <div className="rs-bars" aria-hidden="true">{balances.map(key=><i key={key} className={key} style={{width:(a[key]/a.issued*100)+'%'}}/>)}</div>
      <div className="rs-figures">{balances.map(key=><span key={key}><small><i className={key}/>{key}</small><strong>{display(a[key])}</strong></span>)}</div>
    </section>
    {a.incidents.filter((i)=>!i.resolution).map((i,index:number)=><section key={i.id+index} className="rs-line rs-card rs-frozen card">
      <span><b>Spending frozen · {i.reason}</b><small>Update the provider statement and record independent reconciliation.</small></span>
      {action('Resolve discrepancy',options('reconciler',[actors.find((u)=>u.id===i.actor)?.controller]),()=>open('resolve',i.id))}
    </section>)}
    <section className="card rs-card rs-line">
      <div className="row"><span className="rs-icon">{statement?<ShieldCheck size={20}/>:<Database size={20}/>}</span>
        <div><h2>{person(a.provider)} · {statement?display(statement.amount)+' reported':'Statement needed'}</h2>
          <small>{statement?'Expires '+date(statement.expires)+' · '+statement.evidence:'Record provider backing before approving requests. Use independent source references.'}</small></div>
      </div>
      {action('Record statement',actors.filter((u)=>live?a.mandate.sources.includes(u.id)&&!a.reports.some((r)=>r.mandate===a.mandate.digest&&r.actor===u.id&&r.sequence>a.sequence):u.id===a.provider),()=>open('observe'))}
    </section>
    <section className="card rs-list"><div className="rs-line rs-heading"><h2>Commitments</h2><span className="badge">{pending.length}</span></div>
      {!pending.length&&<div className="rs-empty"><Plus size={22}/><b>{a.closed?'Allocation closed':'No requests yet'}</b><small>Buyers can request an amount. A director reserves it after checking the source.</small></div>}
      {pending.map((o)=>{
        const conflicts=[o.controller,o.beneficiary]
        const rec=receipts.filter((r)=>r.orderId===o.id)
        const next=o.status==='requested'?options('director',conflicts):o.status==='held'?(live?options('custodian').filter((p)=>p.id===a.mandate.custodian):options('owner',[...conflicts,o.approval?.controller])):options('reconciler',[o.dispatch?.controller,o.beneficiary])
        const cancellable=['held','requested'].includes(o.status)
        return <article key={o.id}>
          <div className="rs-line"><div><b>{o.purpose}</b><small>{person(o.actor)} → {person(o.recipient)} · {date(o.at)}</small></div>
            <div className="rs-right"><b>{display(o.maximum)}</b><small>{labels[o.status]}</small></div></div>
          <div className="rs-line">
            <details><summary>Evidence &amp; receipts ({rec.length})</summary>
              <small>{o.evidence}</small>
              <small>Request · {o.digest}</small>
              {o.approval&&<small>Approved by {person(o.approval.actor)} · {o.approval.digest}</small>}
              {o.dispatch&&<small>Dispatched by {person(o.dispatch.actor)} · {o.dispatch.operation}</small>}
              {rec.map((r)=><small key={r.id}>{r.reference} · {r.kind} · {display(r.amount+r.fee)} · {r.status} · {r.evidence}</small>)}
            </details>
            <div className="rs-actions">
              {cancellable&&(o.actor===actor.id||actor.roles.includes('director'))&&<button className="btn small" onClick={()=>open('cancel',o.id)}>Cancel</button>}
              {cancellable&&!blocked&&(!statement||o.status==='held'&&statement.id!==o.approval?.statement?
                <small>{statement?'Statement changed. Cancel and reissue.':'Statement required'}</small>:
                action(o.status==='held'?'Dispatch':'Approve',next,()=>open(o.status==='held'?'dispatch':'approve',o.id),true))}
              {o.dispatch&&action(o.status==='settled'?'Record refund':'Reconcile',next,()=>{open('receipt',o.id);if(o.status==='settled')setKind('refund')})}
            </div>
          </div>
        </article>
      })}
    </section>
    <section className="card rs-list"><div className="rs-line rs-heading"><h2>Postings</h2><span className="muted">{entries.length} entries</span></div>
      {!entries.length&&<div className="rs-empty"><small>Paired movements appear when a reservation is approved.</small></div>}
      {[...entries].reverse().map((e,i:number)=><div className="rs-entry rs-line" key={i}>
        <div><b>{e.from} → {e.to}</b><small>{e.why} · {person(e.actor)} · {date(e.at)} {e.reference&&' · '+e.reference}</small></div>
        <b>{display(e.amount)}</b></div>)}
    </section>
    <div className="rs-line"><small>Holds stay reserved while delivery is uncertain. Refunds retire capacity. No real payments are initiated.</small>
      {live&&a.closed&&actor.roles.includes('owner')&&<button className="btn small" onClick={()=>open('renew')}>Renew allocation</button>}
      {!a.closed&&!frozen(a)&&actor.roles.includes('owner')&&<button className="btn small" onClick={()=>open('close')}>Close allocation</button>}
    </div>
    {mode&&<Dialog title={titles[mode]} close={()=>open('')}><form onSubmit={submit} className="stack">
      <small>{actor.name} · {a.name}</small>
      {order&&<p><b>{order.purpose}</b><br/>{display(order.maximum)} maximum to {person(order.recipient)}<br/>{order.evidence}</p>}
      {mode==='request'&&<>
        <label>Purpose<input name="purpose" required maxLength={160} placeholder="e.g. Integration test environment"/></label>
        <label>Recipient<select name="recipient" required defaultValue=""><option value="">Choose a member</option>{actors.filter((p)=>p.controller!==actor.controller).map((p)=><option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
        {numberField('maximum','Maximum including fees',Math.min(a.available,usd?25000:3600),true)}
      </>}
      {mode==='observe'&&<>
        <small>Enter the verified custodian balance before outstanding holds. A new statement supersedes the prior one and invalidates its pending approvals.</small>
        {live&&<label>Independent upstream identifier<input name="upstream" required/></label>}
        {numberField('amount','Provider balance',0)}
      </>}
      {mode==='receipt'&&order&&<>
        <div className="rs-line"><b>Still held</b><b>{display(order.held)}</b></div>
        <label>Receipt type<select name="kind" value={kind} onChange={e=>setKind(e.target.value)}>
          {order.status==='sent'&&<><option value="final">Final settlement</option><option value="partial">Partial fill</option></>}
          <option value="refund">Refund</option>
        </select></label>
        <label>Provider receipt ID<input required name="reference" maxLength={120}/></label>
        {kind==='refund'&&<label>Original receipt ID<input required name="fill" maxLength={120}/></label>}
        {numberField('amount','Amount',kind==='refund'?0:order.held,kind==='refund')}
        {kind!=='refund'&&numberField('fee','Fee',0)}
      </>}
      {mode==='renew'&&<>
        <small>Sign a new allocation after obtaining fresh backing. Previous outstanding holds will reduce the available backing.</small>
        {numberField('issued','New limit',0,true)}
        <label>End of new allocation (local time)<input name="endsAt" type="datetime-local" required/></label>
      </>}
      {['request','observe','receipt','resolve','renew'].includes(mode)&&<label>Evidence<input required maxLength={500} name="evidence" placeholder="Statement ID or source reference"/></label>}
      {mode==='cancel'&&<p>Release any reserved capacity and retain the request in history?</p>}
      {mode==='close'&&<p>Retire {display(a.available)} and stop new spending in this period? Unsettled holds stay reserved until reconciliation or cancellation.</p>}
      {mode==='dispatch'&&<p>Record this instruction for the custodian. No external transfer is initiated. Reconcile any outstanding amount using a provider receipt.</p>}
      {mode==='approve'&&<small>Bind the current provider statement and reserve this exact maximum. An independent custodian must dispatch.</small>}
      {alert}
      <div className="rs-actions"><button type="button" className="btn" onClick={()=>open('')}>Back</button><button disabled={busy} className="btn primary"><Check size={16}/>{titles[mode]}</button></div>
    </form></Dialog>}
  </div>
}
