import {useState,useEffect,useRef} from 'react'
import {ArrowLeft, Check, ChevronRight, Copy, Fingerprint, Plus, RefreshCw} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import './founding.css'

type Seat='board'|'publisher'|'executive'|'reviewer'|'voter'
type Party={id:string,name:string,seat:Seat,roles:string[],weight:number}
type Operation='create'|'revise'|'invite'|'join'|'consent'|'withdraw'|'activate'|'remove'|'revoke'
type Packet={
  id:string,name:string,mission:string,appendix:string,collective:boolean,creator:string,origin:string,
  revision:number,participants:Party[],nonce:string,expiresAt:string,
  rules:{charter:{quorum:number,threshold:number,minControllers:number,noticeHours:number,actingHours:number},delayHours:number}
}
type Draft=Packet&{
  digest:string,receipt?:string,
  consents:string[],packet:Packet,status:'draft'|'committing'|'active',realm:string,
  canActivate:boolean,invitations:{tokenHash:string,seat:Seat,expiresAt:string}[],seat?:Seat
}
const prefix='/api/founding/'
const label={board:'Board member',publisher:'Publisher',executive:'Executive',reviewer:'Backup reviewer',voter:'Backup voter'}
function Rules({collective}:{collective:boolean}){
  return <div className="fn-terms">
    <b>{collective?'Board and executives':'Board governance'}</b>
    <p>At least two board members, one independent publisher{collective?' and at least two executives':''} must join. Board members share owner access. Each seat carries equal voting weight in its group.</p>
    <p><strong>Plan for succession.</strong> Use three or more board seats. With only two, recusal can block replacement of a director unless you appoint a backup electorate.</p>
    <p>All founders must sign the same version. Founding creates a shared workspace. It does not legally incorporate the organization.</p>
  </div>
}

type TermsProps={draft?:Draft,save:(op:Operation,fields:Record<string,unknown>)=>void,busy:boolean,cancel:()=>void}
function Terms({draft,save,busy,cancel}:TermsProps){
 const [collective,set]=useState(draft?.collective??false)
 return <form className="card stack" onSubmit={e=>{
   e.preventDefault()
   const form=new FormData(e.currentTarget)
   const fields=Object.fromEntries(['name','mission','appendix'].map(k=>[k,String(form.get(k)).trim()]))
   save(draft?'revise':'create',draft?fields:{...fields,collective})
 }}>
   <h2>{draft?'Revise agreement':'Propose an organization'}</h2>
   <label>Organization name<input name="name" required minLength={3} maxLength={90} defaultValue={draft?.name}/></label>
   <label>Mission<textarea name="mission" required minLength={3} maxLength={500} defaultValue={draft?.mission}/></label>
   <label>Appendix<textarea name="appendix" maxLength={4000} defaultValue={draft?.appendix} placeholder="Additional terms or a reference to an agreed document"/></label>
   {!draft&&<label className="row"><input type="checkbox" checked={collective} onChange={e=>set(e.target.checked)}/>Include a separate executive voting group</label>}
   <Rules collective={collective}/>
   <p>{draft?'A revision cancels invitations and requires fresh consent from all founders.':'You will join as a board member. Signing this proposal does not count as your consent to activate it.'}</p>
   <div className="row"><button disabled={busy} className="btn primary"><Fingerprint size={16}/>{draft?'Sign revision':'Sign proposal'}</button><button type="button" disabled={busy} className="btn" onClick={cancel}>Cancel</button></div>
 </form>
}

function InvitationCode({code,done}:{code:string,done:()=>void}){
 const [visible,reveal]=useState(false)
 const [message,set]=useState('')
 return <section className="card stack" aria-label="New invitation">
  <h2>Invitation code</h2>
  <p>Share this single-use code privately. Anyone with it can claim the offered seat. You cannot see it again after closing this panel.</p>
  <input readOnly type={visible?'text':'password'} value={code} aria-label="New invitation code"/>
  <div className="row"><button className="btn primary" onClick={async()=>{
    try{await navigator.clipboard.writeText(code);set('Code copied.')}
    catch{reveal(true);set('Select and copy the code manually.')}
  }}><Copy size={16}/>Copy code</button>
   <button className="btn" onClick={()=>reveal(!visible)}>{visible?'Hide':'Reveal'}</button>
   <button className="btn" onClick={done}>Done</button></div>
  {message&&<p role="status">{message}</p>}
 </section>
}

type FoundingProps={
  user:{id:string}
  api:typeof import('./session').api
  command:typeof import('./session').command
  created:(workspace:unknown)=>Promise<void>
}
export default function Founding({user,api,command,created}:FoundingProps){
 const [items,list]=useState<Draft[]>([])
 const [draft,select]=useState<Draft>()
 const [mode,set]=useState('list')
 const [busy,pending]=useState(false)
 const lock=useRef(false)
 const [error,fail]=useState('')
 const [notice,tell]=useState('')
 const [seat,assign]=useState<Seat>('board')
 const [code,show]=useState('')
 const [token,edit]=useState('')
 const [review,ack]=useState(false)
 const [remove,choose]=useState('')
 function reset(next='list',d?:Draft){
   fail('');tell('');select(d);set(next);show('');ack(false);assign('board');choose('')
   if(next!=='preview')edit('')
 }
 async function run(action:()=>Promise<void>){
   if(lock.current)return
   lock.current=true
   pending(true);fail('');tell('')
   try{await action()}catch(e){
     fail(e instanceof Error?(e.name==='NotAllowedError'?'Passkey approval was cancelled.':e.message):'Unable to update the agreement.')
     ack(false)
   }finally{pending(false);lock.current=false}
 }
 function load(id?:string){
   run(async()=>{
     const result:{items:Draft[]}=await api(prefix+'list',{})
     list(result.items)
     const current=result.items.find(d=>d.id===id)
     if(current)reset('packet',current)
     else reset()
   })
 }
 useEffect(()=>{load()},[user.id])
 function save(op:Operation,fields:Record<string,unknown>={}){
   run(async()=>{
     let body=fields
     if(op!=='create'){
       if(!draft)throw Error('Select an agreement first.')
       body=op==='join'?{token,digest:draft.digest}:{id:draft.id,digest:draft.digest,...fields}
     }
     const {token:newCode,...updated}=await command(prefix+op,body)
     reset('packet',updated as Draft)
     list(old=>[updated as Draft,...old.filter(item=>item.id!==updated.id)])
     if(newCode)show(newCode)
     tell(({create:'Proposal recorded.',revise:'Agreement revised.',invite:'Invitation signed.',join:'Seat accepted. Review the updated roster before consenting.',consent:'Consent recorded.',withdraw:'Consent withdrawn.',activate:'Organization formed.',remove:'Founder removed from proposal.',revoke:'Invitation revoked.'})[op])
   })
 }
 const active=draft?.status==='active'
 const committing=draft?.status==='committing'
 const matched=draft?.packet && hash(draft.packet)===draft.digest &&
   (Object.keys(draft.packet) as (keyof Packet)[]).every(k=>hash(draft.packet[k])===hash(draft[k]))
 const expired=draft&&Date.parse(draft.packet.expiresAt)<=Date.now()
 const charter=draft?.packet.rules.charter
 const count=(seat:Seat)=>draft?.participants.filter(p=>p.seat===seat).length||0
 const enough=count('board')>=2&&count('publisher')>=1&&(!draft?.collective||count('executive')>=2)&&
   ((!count('reviewer')&&!count('voter'))||(count('reviewer')>=2&&count('voter')>=2))
 const signed=draft?.consents.includes(user.id)
 const owner=draft?.creator===user.id
 const preview=mode==='preview'
 const target=draft?.participants.find(p=>p.id===remove)
 const ready=draft?.canActivate
 return <div className="founding stack">
   <div className="page-head"><h1>Joint founding</h1>
   {!code&&<div className="row">
    {mode!=='list'&&<button className="btn" disabled={busy} onClick={()=>load()}><ArrowLeft size={15}/>All agreements</button>}
    {['list','packet'].includes(mode)&&<button className="btn" disabled={busy} onClick={()=>load(draft?.id)}><RefreshCw size={15}/>Refresh agreements</button>}
   </div>}</div>
   {mode==='list'&&<>
    <div className="card stack">
     <h2>Found an organization together</h2>
     <p>Prepare a shared agreement and invite the other founders. Each founder signs with their workspace passkey. A proposal has no operational authority.</p>
     <div className="row">
      <button className="btn primary" disabled={busy} onClick={()=>reset('new')}><Plus size={16}/>New proposal</button>
      <button className="btn" disabled={busy} onClick={()=>reset('join')}>Join founding</button>
     </div>
    </div>
    <section className="card stack"><h2>Your agreements</h2>
    {!items.length&&!busy&&<p className="muted">No agreements yet.</p>}
    {items.map(item=><button className="fn-entry row" key={item.id} disabled={busy} onClick={()=>load(item.id)}>
     <span><b>{item.name}</b><small>Revision {item.revision} · {item.consents.length} of {item.participants.length} signed</small></span>
     <span className="badge">{item.status}</span><ChevronRight size={16}/>
    </button>)}</section>
   </>}
   {mode==='join'&&<form className="stack card" onSubmit={e=>{e.preventDefault();run(async()=>reset('preview',await api(prefix+'preview',{token})))}}>
    <label>Founding code<input type="password" required autoComplete="off" value={token} onChange={e=>edit(e.target.value.trim())}/></label>
    <div><button disabled={busy} className="btn primary">Preview terms</button></div>
   </form>}
   {['new','edit'].includes(mode)&&<Terms {...{draft,busy,save}} cancel={()=>reset(draft?'packet':'list',draft)}/>}
   {code&&<InvitationCode code={code} done={()=>show('')}/>}
   {draft&&charter&&!code&&['preview','packet'].includes(mode)&&<>
    <section className="card stack">
     <div className="page-head"><h2>{draft.name}</h2><span className="badge">Revision {draft.revision} · {draft.status}</span></div>
     <Rules collective={draft.collective}/>
     <div><b>Mission</b><p className="fn-text">{draft.mission}</p></div>
     <div><b>Appendix</b><p className="fn-text">{draft.appendix||'None'}</p></div>
     <div className="fn-terms">
       <b>Voting and continuity</b>
       <p>Quorum {charter.quorum}% · Approval {charter.threshold}% · Minimum independent controllers {charter.minControllers}</p>
       <p>Notice {charter.noticeHours} hours · Acting appointment {charter.actingHours} hours</p>
       {draft.collective&&<p>Publication delay {draft.packet.rules.delayHours} hours</p>}
       {!active&&<p>{expired?'Expired':'Consent deadline'} · {new Date(draft.packet.expiresAt).toLocaleString()}</p>}
     </div>
     <div><b>Agreement fingerprint</b><code>{draft.digest}</code></div>
     <p className="muted">Compare the fingerprint and workspace account IDs with each founder over a separate trusted channel.</p>
     <details><summary>Inspect the full founding packet</summary><pre>{JSON.stringify(draft.packet,null,2)}</pre></details>
     {!matched&&<p className="fn-error" role="alert">The packet and fingerprint do not match. Refresh before signing.</p>}
     {owner&&!active&&!committing&&!preview&&<div><button disabled={busy} className="btn" onClick={()=>reset('edit',draft)}>Revise terms</button></div>}
    </section>
    <section className="card stack">
     <div className="page-head"><h2>Founders</h2><span className="badge">{draft.consents.length} of {draft.participants.length} signed</span></div>
     {draft.participants.map(p=><div key={p.id} className="fn-party stack">
       <div className="page-head"><b>{p.name}{p.id===user.id?' (you)':''}</b>
        <span className="row">{draft.consents.includes(p.id)?<><Check size={16}/>Signed</>:'Awaiting consent'}</span></div>
       <code>{p.id}</code><p>{label[p.seat]} · {p.roles.join(', ')}</p>
       {owner&&!preview&&!active&&!committing&&p.id!==user.id&&<div>
        {target?.id===p.id?<div className="stack"><p>Remove {p.name} from this agreement? This clears existing consents and invitations.</p>
         <div className="row"><button disabled={busy} className="btn" onClick={()=>choose('')}>Cancel</button>
         <button disabled={busy||!matched} className="btn danger" onClick={()=>save('remove',{userId:p.id})}>Sign removal</button></div></div>:
         <button disabled={busy} className="btn small" onClick={()=>choose(p.id)}>Remove founder</button>}
       </div>}
     </div>)}
    </section>
    {preview?<section className="card stack"><h2>Offered seat · {draft.seat?label[draft.seat]:'Unavailable'}</h2>
      <p>Joining shares your display name and workspace account ID with the group. You will review and sign the resulting packet separately.</p>
      <div><button className="btn primary" disabled={busy||!matched||!draft.seat} onClick={()=>save('join')}>Sign and accept seat</button></div>
    </section>:active?<section className="card stack"><h2>Organization formed</h2>
      <div>Organization ID<code>{draft.realm}</code></div><div>Founding receipt<code>{draft.receipt}</code></div><div><button className="btn primary" disabled={busy} onClick={()=>run(async()=>created(await api('/api/org/read',{realm:draft.realm})))}>Open organization</button></div>
    </section>:committing?<section className="card stack">
      <h2>Activation in progress</h2><p>Retry the signed activation to finish recording this organization.</p>
      <div><button className="btn primary" disabled={busy||!matched} onClick={()=>save('activate')}>Resume activation</button></div>
    </section>:<>
    {owner&&<section className="card stack"><h2>Invite another founder</h2>
     <p>For optional backup coverage, appoint at least two backup voters and two backup reviewers. Leave both groups empty to proceed without backups.</p>
     <div className="row"><select aria-label="Founding seat" value={seat} onChange={e=>assign(e.target.value as Seat)}>
       <option value="board">Board member</option><option value="publisher">Publisher</option>
       <option value="reviewer">Backup reviewer</option><option value="voter">Backup voter</option>
       {draft.collective&&<option value="executive">Executive</option>}
     </select>
     <button className="btn" disabled={busy||!matched||expired} onClick={()=>save('invite',{seat})}>Sign invitation</button></div>
     {draft.invitations?.map(grant=><div className="page-head" key={grant.tokenHash}><span>{label[grant.seat]} · expires {new Date(grant.expiresAt).toLocaleString()}<code>{grant.tokenHash}</code></span>
       <button disabled={busy||!matched} className="btn small danger" onClick={()=>save('revoke',{tokenHash:grant.tokenHash})}>Revoke invitation</button></div>)}
    </section>}
    <section className="card stack"><h2>Founding consent</h2>
     <p>Changes to the roster or terms require fresh signatures. Withdrawing before activation cancels all invitations and resets every founder’s consent.</p>
     {expired&&<p className="fn-error">This agreement expired. The organizer can submit a revision to reopen it.</p>}
     {!enough&&<p className="muted">Complete the required seats before collecting consent.</p>}
     {enough&&(!signed||ready)&&<label className="row"><input type="checkbox" checked={review} onChange={e=>ack(e.target.checked)}/>I reviewed the terms, workspace account IDs, roles and fingerprint for this revision.</label>}
     <div className="row">
       {!signed&&<button className="btn primary" disabled={!review||busy||!matched||!enough||expired} onClick={()=>save('consent')}><Fingerprint size={16}/>Sign agreement</button>}
       {signed&&<button className="btn danger" disabled={busy||!matched} onClick={()=>save('withdraw')}>Withdraw consent</button>}
       {ready&&signed&&<button className="btn primary" disabled={!review||busy||!matched||!enough||expired} onClick={()=>save('activate')}>Activate organization</button>}
     </div>
    </section></>}
   </>}
   {busy&&<div role="status">Waiting for approval or response…</div>}
   {error&&<p className="fn-error" role="alert">{error}</p>}
   {notice&&<p role="status">{notice}</p>}
 </div>
}
