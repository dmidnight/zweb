import {type FormEvent,useEffect,useRef,useState} from 'react'
import {Bot,Server,Fingerprint,Plus,ShieldOff,X} from 'lucide-react'
import {active,machineId,validWorkloadKey} from '../../../packages/kernel/delegation.ts'
import './agents.css'

type Named={id:string,name:string}
type Target={id:string,title:string}
type Scope={missionIds:string[],caseIds:string[],accountIds?:string[],actions:string[],maxCost:number}
type Grant={id:string,name:string,publicKey:string,controller:string,provider:string,kind:string,roles:string[],
  scope:Scope,parent?:string|null,expiresAt:string,createdAt:string,issuer:string,revokedAt?:string}
type Details=Omit<Grant,'id'|'createdAt'|'issuer'|'revokedAt'>
type Proposal=({type:'delegate.grant'} & Details)|{type:'delegate.revoke',grantId:string}
type DirectoryProps={
  workspace:{realm:string,roles:string[],members:Named[],book:{head:string}},
  state:{delegation?:{grants:Grant[]},work:{missions:Target[]},cases:{items:Target[]},resources?:{accounts:Named[]},governance:unknown},
  user:{id:string},send:(packet:Proposal)=>Promise<unknown>
}
const labels:Record<string,string>={
 'work.claim':'Claim tasks','work.renew':'Renew leases','work.submit':'Submit results',
 'work.dispute':'Dispute results','resource.observe':'Record observations',
 'dispatch.claim':'Claim dispatch','dispatch.release':'Release dispatch','dispatch.receipt':'Record receipt',
 'work.review':'Review results','work.note':'Record context','case.act':'Perform case steps'
}
const allRoles=['analyst','developer','runner','reviewer','designer','controller','cashier','oracle']
const usd=(value:number)=>(value/100).toLocaleString('en-US',{style:'currency',currency:'USD'})
const when=(iso:string)=>new Date(iso).toLocaleString()
const local=(ms:number)=>{
  const d=new Date(ms)
  return new Date(ms-d.getTimezoneOffset()*60000).toISOString().slice(0,16)
}
const join=(values:string[])=>values.join(', ')||'None'
function Checks({name,legend,items}:{name:string,legend:string,items:Target[]}){
  return <fieldset><legend>{legend}</legend>
    {items.length?<div className="agents-grid">{items.map(item=><label key={item.id} className="agents-check">
      <input type="checkbox" name={name} value={item.id}/>
      <span>{item.title}{item.id!==item.title&&<small className="muted">{item.id}</small>}</span>
    </label>)}</div>:<span className="muted">No available {legend.toLowerCase()}</span>}
  </fieldset>
}
function describe(ids:string[],items:Target[]){
  return join(ids.map(id=>{const item=items.find(i=>i.id===id);return item?item.title+' · '+id:id}))
}
export default function Agents(props:DirectoryProps){
  return <Directory key={props.workspace.realm+'/'+props.user.id} {...props}/>
}

function Directory({state,workspace,user,send}:DirectoryProps){
 const grants:Grant[]=state.delegation?.grants??[]
 const missions:Target[]=state.work.missions
 const cases:Target[]=state.cases.items
 const accounts:Target[]=(state.resources?.accounts??[]).map((a:Named)=>({id:a.id,title:a.name}))
 const members:Named[]=workspace.members
 const owner=workspace.roles.includes('owner')
 const [clock,tick]=useState(Date.now)
 const [mode,choose]=useState<'grant'|'revoke'>('grant')
 const [current,select]=useState<Grant>()
 const [packet,review]=useState<Proposal|null>(null)
 const [head,pin]=useState('')
 const [error,report]=useState('')
 const [message,notify]=useState('')
 const [busy,pending]=useState(false)
 const [formKey,reset]=useState(0)
 const modal=useRef<HTMLDialogElement>(null)
 const title=useRef<HTMLHeadingElement>(null)
 useEffect(()=>{const timer=setInterval(()=>tick(Date.now()),15000);return ()=>clearInterval(timer)},[])
 const isActive=(g:Grant)=>active(state,g.id,new Date(clock).toISOString())
 const parent=mode==='grant'?current:undefined
 const live=grants.filter(isActive)
 const person=(id:string)=>members.find(m=>m.id===id)?.name??id
 const limit=Math.min(clock+365*86400000,parent?Date.parse(parent.expiresAt):Infinity)
 const stale=head!==workspace.book.head
 const roles=parent?.roles??allRoles
 const actions=(parent?.scope.actions??Object.keys(labels)).filter(id=>labels[id])
 const availableMissions=missions.filter(m=>!parent||parent.scope.missionIds.includes(m.id))
 const availableAccounts=accounts.filter(a=>!parent||parent.scope.accountIds?.includes(a.id))
 const availableCases=cases.filter(c=>!parent||parent.scope.caseIds.includes(c.id))
 function fields(g:Details){
   return <dl className="agents-fields">
     <dt>Controller</dt><dd>{person(g.controller)}<small className="muted"> · {g.controller}</small></dd>
     <dt>Provider</dt><dd>{g.provider}</dd>
     {g.parent&&<><dt>Delegated by</dt><dd>{grants.find(p=>p.id===g.parent)?.name} · {g.parent}</dd></>}
     <dt>Roles</dt><dd>{join(g.roles)}</dd>
     <dt>Actions</dt><dd>{join(g.scope.actions.map(a=>labels[a]||a))}</dd>
     <dt>Missions</dt><dd>{describe(g.scope.missionIds,missions)}</dd>
     <dt>Cases</dt><dd>{describe(g.scope.caseIds,cases)}</dd>
     <dt>Accounts</dt><dd>{describe(g.scope.accountIds??[],accounts)}</dd>
     <dt>Per-lease ceiling</dt><dd>{usd(g.scope.maxCost)}</dd>
     <dt>Expires</dt><dd>{when(g.expiresAt)}</dd>
     <dt>ML-DSA-65</dt><dd><details><summary>View public key</summary><code>{g.publicKey}</code></details></dd>
   </dl>
 }
 function start(action:'grant'|'revoke',target?:Grant){
   choose(action);select(target);pin(workspace.book.head)
   reset(v=>v+1);report('');notify('');tick(Date.now())
   review(action==='revoke'?{type:'delegate.revoke',grantId:target!.id}:null)
   modal.current?.showModal()
   modal.current?.scrollTo(0,0)
 }
 function prepare(event:FormEvent<HTMLFormElement>){
   event.preventDefault()
   const f=new FormData(event.currentTarget)
   const read=(k:string)=>String(f.get(k)??'').trim()
   const list=(k:string)=>f.getAll(k).map(String)
   const scope={actions:list('actions'),missionIds:list('missions'),caseIds:list('cases'),accountIds:list('accounts'),maxCost:Math.round(Number(read('cap'))*100)}
   if(!scope.actions.length||!list('roles').length)return report('Choose at least one role and action.')
   if(scope.actions.some(a=>a.startsWith('work.'))!==Boolean(scope.missionIds.length))return report('Select both a work action and at least one mission, or leave both empty.')
   if(scope.actions.some(a=>a==='case.act'||a.startsWith('dispatch.'))!==Boolean(scope.caseIds.length))return report('Select a case or dispatch action and at least one case together.')
   if(scope.actions.includes('resource.observe')!==Boolean(scope.accountIds.length))return report('Select observations and at least one account together.')
   if(scope.actions.includes('resource.observe')&&!list('roles').includes('oracle'))return report('An oracle role is required for observations.')
   if(scope.actions.some(a=>a.startsWith('dispatch.'))&&!list('roles').includes('runner'))return report('A runner role is required for dispatch.')
   if(!read('name')||!(parent?.provider||read('provider')))return report('Enter a name and provider.')
   const publicKey=read('publicKey')
   if(!validWorkloadKey(publicKey))return report('Paste the ML-DSA-65 public key printed by your worker.')
   const expiresAt=new Date(read('expiry'))
   if(!(expiresAt.getTime()>Date.now()&&expiresAt.getTime()<=limit))return report('Select a future expiry within the permitted interval.')
   review({type:'delegate.grant',kind:parent?.kind??read('kind'),name:read('name'),publicKey,
     roles:list('roles'),provider:parent?.provider??read('provider'),controller:parent?.controller??read('controller'),
     scope,expiresAt:expiresAt.toISOString(),...(parent?{parent:parent.id}:{})})
   report('')
   modal.current?.scrollTo(0,0)
   title.current?.focus()
 }
 async function sign(){
   if(!packet||busy||stale)return
   pending(true);report('')
   try{
     await send(packet)
     notify(mode==='grant'?'Grant recorded. Use the machine ID on the worker.':'Grant revoked. Review any work already in flight.')
     modal.current?.close()
   }catch(e){report(e instanceof Error?e.message:'Could not record the change.')}
   finally{pending(false)}
 }
 return <div className="agents stack">
   <div className="page-head"><div><h1>Agents</h1><p className="muted">{live.length} active · {grants.length} grants</p></div>
    {owner&&<button className="btn primary" onClick={()=>start('grant')}><Plus size={16}/>Enroll worker</button>}
   </div>
   <section className="card stack">
    <div className="agents-title"><span className="agents-icon"><Bot size={24}/></span><div><h2>Worker access</h2>
    <p className="muted">Each worker signs requests with its own ML-DSA-65 key. Grants limit what it can do, where it can act and when its access ends.</p></div></div>
    <details><summary>Connect a machine</summary>
     <div className="stack agents-line">
      <p>Generate a key on the machine that will run the worker. Keep the private key file on that machine.<code>zweb-node keygen "$HOME/.zweb-worker-key.json"</code></p>
      <p>Have an owner confirm the public key with the operator and grant access to the intended missions or cases. Configure the worker with the service origin, organization ID and machine ID. See apps/api/WORKERS.md for provider settings.</p>
      <div>Service origin<code>{location.origin}</code></div>
      <div>Organization ID (realm)<code>{workspace.realm}</code></div>
     </div>
    </details>
   </section>
   {message&&<p role="status">{message}</p>}
   {!grants.length&&<section className="card stack"><h2>No workers enrolled</h2><p className="muted">{owner?'Create a mission, open a case or register an account before granting access.':'An owner can enroll workers for this organization.'}</p></section>}
   {grants.map(g=>{
     const enabled=isActive(g)
     const Icon=g.kind==='agent'?Bot:Server
     return <section key={g.id} className="card stack">
       <div className="page-head"><div className="agents-title"><Icon size={20}/><h2>{g.name}</h2><span className={'badge '+(enabled?'agents-good':'')}>{enabled?'Active':g.revokedAt?'Revoked':Date.parse(g.expiresAt)<=clock?'Expired':'Inactive'}</span></div>
        <div className="row">
         {enabled&&owner&&<button className="btn small" onClick={()=>start('grant',g)}>Delegate subset</button>}
         {enabled&&(owner||user.id===g.controller)&&<button className="btn small danger" onClick={()=>start('revoke',g)}><ShieldOff size={14}/>Revoke</button>}
        </div>
       </div>
       <div>Machine ID<code>{g.id}</code></div>
       {fields(g)}
       <p className="muted">Granted by {person(g.issuer)} · {when(g.createdAt)}{g.revokedAt&&' · Revoked '+when(g.revokedAt)}</p>
     </section>
   })}
   <dialog ref={modal} aria-labelledby="agents-heading" onCancel={e=>{if(busy)e.preventDefault()}}>
    <div className="stack">
     <div className="page-head"><h2 ref={title} tabIndex={-1} id="agents-heading">{mode==='revoke'?'Revoke worker access':packet?'Review grant':parent?'Delegate a subset':'Enroll worker'}</h2>
      <button aria-label="Close" disabled={busy} onClick={()=>modal.current?.close()}><X size={18}/></button>
     </div>
     {mode==='grant'&&<div hidden={!!packet}>
      <form key={formKey} className="stack" onSubmit={prepare}>
       <label className="agents-label">Worker name<input required name="name" maxLength={80}/></label>
       <label className="agents-label">ML-DSA-65 public key<input required name="publicKey" autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="Paste the worker public key" title="2,603 unpadded base64url characters" maxLength={2603}/></label>
       <label className="agents-label">Worker type<select name="kind" disabled={!!parent} defaultValue={parent?.kind??'agent'}><option value="agent">Agent</option><option value="system">System</option></select></label>
       {parent?<p>Inherits {parent.name}’s controller {person(parent.controller)} and provider {parent.provider}.</p>:<>
         <label className="agents-label">Accountable controller<select name="controller" required defaultValue=""><option disabled value="">Choose a member</option>{members.map(m=><option key={m.id} value={m.id}>{m.name} · {m.id.slice(0,8)}</option>)}</select></label>
         <label className="agents-label">Provider<input required name="provider" maxLength={80} pattern="[A-Za-z0-9_.:\-]{1,80}" title="Letters, digits, periods, underscores, hyphens and colons"/></label>
       </>}
       <Checks name="roles" legend="Roles" items={roles.map(id=>({id,title:id}))}/>
       <Checks name="actions" legend="Actions" items={actions.map(id=>({id,title:labels[id]}))}/>
       <Checks name="missions" legend="Missions" items={availableMissions}/>
       <Checks name="cases" legend="Cases" items={availableCases}/>
       <Checks name="accounts" legend="Accounts" items={availableAccounts}/>
       <div className="agents-grid">
        <label className="agents-label">Per-lease ceiling in USD<input type="number" name="cap" required min="0" max={(parent?.scope.maxCost??1e12)/100} step="0.01" defaultValue="0"/></label>
        <label className="agents-label">Expires in local time<input type="datetime-local" required name="expiry" max={local(limit)} defaultValue={local(Math.min(clock+86400000,limit))}/></label>
       </div>
       <button className="btn primary">Review grant</button>
      </form>
     </div>}
     {packet&&<>
      <h3>{packet.type==='delegate.grant'?packet.name:current?.name}</h3>
      {packet.type==='delegate.grant'?<><p>Confirm the machine ID and scope with the operator before granting access.</p><code>{machineId(packet.publicKey)}</code>{fields(packet)}</>:<>
        <p className="agents-warning">This blocks further use of this grant and any grants derived from it. Check outstanding leases and uncertain actions before reassigning work.</p>
        {current&&fields(current)}
      </>}
      <div className="row agents-buttons">
       {mode==='grant'&&<button className="btn" disabled={busy} onClick={()=>{review(null);report('')}}>Edit</button>}
       <button className={'btn '+(mode==='grant'?'primary':'danger')} disabled={busy||stale} onClick={sign}><Fingerprint size={16}/>{busy?'Signing…':mode==='grant'?'Sign grant':'Sign revocation'}</button>
      </div>
     </>}
     {stale&&<p role="alert">The organization changed. Close and review again.</p>}
     {error&&<p role="alert">{error}</p>}
    </div>
   </dialog>
 </div>
}
