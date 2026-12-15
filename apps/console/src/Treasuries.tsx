import {useEffect,useRef,useState,type FormEvent} from 'react'
import {Plus,RefreshCw,ShieldCheck,LockKeyhole,ArrowUpRight} from 'lucide-react'
import {api,command} from './session'
import {errorMessage} from './errors'
import {validAddress} from './uaddress'
import Disbursement,{type Spend} from './Disbursement'
import './treasuries.css'

type Member={id:string,name:string,roles:string[]}
type Org={realm:string,name:string,owner:boolean,members:Member[]}
type Vault={
  id:string,realm:string,name:string,purpose:string,receiver:string,address?:string,groupKey:string,
  threshold:number,signers:string[],dailyLimit:string,predecessor?:string,status:'pending'|'active'|'frozen'|'retired',
  approvals:string[],succession:string[],digest:string,creator:string,createdAt:string,reason?:string
}
type Revenue={vault:string,kind:string,id:string,invoice:string,transaction:string,amount:string,at:string,confirmations:number}
type Status={organizations:Org[],vaults:Vault[],payments:Spend[],revenues:Revenue[],observerReady:boolean,chainHeight:number|null,currentUser:string}
type Execute=(op:string,input:Record<string,unknown>,message:string)=>Promise<boolean>
const purposes=['revenue','operating','reserves','payroll','agent','emergency']
const tabs=['Vaults','Payments','Revenue'] as const
const base='/api/treasury/'
const date=(stamp:string)=>new Date(stamp).toLocaleString()
function amount(value:string|bigint){
  const n=String(value).padStart(9,'0')
  return n.slice(0,-8)+'.'+n.slice(-8)+' ZEC'
}
function field(f:FormData,key:string){return String(f.get(key)??'').trim()}
function Create({org,prior,busy,execute,close}:{org:Org,prior?:Vault,busy:boolean,execute:Execute,close:()=>void}){
  const [error,fail]=useState('')
  const [count,select]=useState(0)
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const f=new FormData(e.currentTarget)
    const signers=f.getAll('signer').map(String)
    const threshold=Number(f.get('threshold'))
    if(signers.length<threshold||signers.length>16)return fail('Choose at least the signing threshold and at most 16 signers.')
    const dailyLimit=field(f,'dailyLimit')
    if(BigInt(dailyLimit)>2100000000000000n)return fail('Enter a valid ZEC spending limit.')
    fail('')
    if((e.nativeEvent as SubmitEvent).submitter?.getAttribute('value')==='export'){
      const entry={[field(f,'receiver')]:{realm:org.realm,groupKey:field(f,'groupKey'),threshold,signers}}
      const link=document.createElement('a')
      link.href=URL.createObjectURL(new Blob([JSON.stringify(entry,null,2)+'\n'],{type:'application/json'}))
      link.download='vault-registry-entry.json'
      link.click()
      setTimeout(()=>URL.revokeObjectURL(link.href),1000)
      return
    }
    if(await execute('create',{realm:org.realm,name:field(f,'name'),purpose:prior?.purpose??field(f,'purpose'),
      groupKey:field(f,'groupKey'),receiver:field(f,'receiver'),signers,threshold,dailyLimit,
      ...(prior?{predecessor:prior.id}:{})},'Proposed. Every new signer must confirm the ceremony.'))close()
  }
  return <form className="card stack tv-panel" onSubmit={submit} autoComplete="off">
    <div className="page-head"><h2>{prior?'Replace '+prior.name:'Register a vault'}</h2>
      <button className="btn small" type="button" onClick={close} disabled={busy}>Cancel</button></div>
    <p>Complete distributed key generation outside this wallet first. Give the isolated receiver its incoming viewing key. Never paste seeds, viewing keys or signing shares here.</p>
    {prior&&<p className="tv-warning">A successor requires approval by {prior.threshold} previous signers. Transfer funds separately and keep the original receiver available for outstanding orders.</p>}
    <div className="tv-grid">
      <label>Vault name<input name="name" maxLength={64} required/></label>
      <label>Purpose<select name="purpose" defaultValue={prior?.purpose??'revenue'} disabled={!!prior}>{purposes.map(p=><option key={p} value={p}>{p}</option>)}</select></label>
      <label>Daily limit in zatoshis<input name="dailyLimit" defaultValue={prior?.dailyLimit} required inputMode="numeric" pattern="[1-9][0-9]{0,15}"/></label>
      <label>Signing threshold<input type="number" min={2} max={16} name="threshold" required defaultValue={prior?.threshold??2}/></label>
    </div>
    <label>Receiver fingerprint<input name="receiver" placeholder="SHA-256 of the incoming key" required pattern="[0-9a-f]{64}" title="64 lowercase hexadecimal characters" spellCheck={false}/></label>
    <label>Group public key<input name="groupKey" placeholder="Normalized RedPallas key" required pattern="[0-9a-f]{64}" title="64 lowercase hexadecimal characters" spellCheck={false}/></label>
    <fieldset className="stack"><legend>Signers · {count} selected</legend>
      {org.members.map(m=><label key={m.id} className="tv-choice"><input type="checkbox" name="signer" value={m.id}
        onChange={e=>select(n=>n+(e.target.checked?1:-1))}/><span>{m.name} · {m.roles.join(', ')}<code>{m.id}</code></span></label>)}
    </fieldset>
    {org.members.length<2&&<p>Invite a separate officer with the custodian role in Members before proposing a vault.</p>}
    {error&&<p role="alert">{error}</p>}
    <p>Before proposing, send the registry entry privately to the operator for provisioning. It includes officer IDs, the organization, public key, fingerprint and threshold. Ask the operator to merge this entry into the registry.</p>
    <div className="row">
      <button value="export" type="submit" className="btn" disabled={busy||org.members.length<2}>Download registry entry</button>
      <button className="btn primary" type="submit" disabled={busy||org.members.length<2}>Propose vault</button>
    </div>
  </form>
}

function Enrollment({v,kind,busy,execute}:{v:Vault,kind:'approve'|'succeed',busy:boolean,execute:Execute}){
  const [expected,setExpected]=useState('')
  const [ack,confirm]=useState(false)
  const match=!!expected&&expected.trim()===v.address&&!!validAddress(v.address??'')
  return <form className="tv-inset stack" autoComplete="off" onSubmit={e=>{
    e.preventDefault()
    if(match&&ack)void execute(kind,{id:v.id,digest:v.digest},kind==='approve'?'Enrollment confirmed.':'Succession approved.')
  }}>
    <h3>{kind==='approve'?'Verify your enrollment':'Review as a predecessor signer'}</h3>
    <p>Get the index-zero address independently from your external vault. This comparison checks the registered receiving route. Verify the roster and threshold in your signing device too.</p>
    <label>Verified receiver address<input value={expected} onChange={e=>setExpected(e.target.value)} required placeholder="u1…" spellCheck={false}/></label>
    {expected&&!match&&<p role="alert">Address mismatch. Stop and verify the configuration with the other signers.</p>}
    <label className="tv-choice"><input type="checkbox" required checked={ack} onChange={e=>confirm(e.target.checked)}/>
      I independently verified the group key, receiver fingerprint, policy and signers against the external ceremony.</label>
    <div><button className="btn primary" disabled={!ack||!match||busy}><ShieldCheck size={16}/>{kind==='approve'?'Confirm enrollment':'Approve succession'}</button></div>
  </form>
}

function VaultCard({v,prior,org,user,busy,execute,replace}:{v:Vault,prior?:Vault,org:Org,user:string,busy:boolean,execute:Execute,replace:()=>void}){
  const signer=v.signers.includes(user)
  return <article className="card stack tv-panel">
    <div className="page-head"><div><p className="eyebrow">{v.purpose}</p><h2>{v.name}</h2></div><span className="badge" data-state={v.status}>{v.status}</span></div>
    <div className="tv-grid"><div><strong>{v.threshold} of {v.signers.length} signers</strong><p>Spending quorum</p></div>
      <div><strong>{amount(v.dailyLimit)}</strong><p>Daily policy limit</p></div></div>
    {v.status==='frozen'&&<p className="tv-warning">New activity is blocked. External signing shares remain usable.{v.reason?' Reason · '+v.reason:''}</p>}
    <div className="tv-fields">
      <div>Vault ID<code>{v.id}</code></div>
      <div>Receiver fingerprint<code>{v.receiver}</code></div>
      <div>Group public key<code>{v.groupKey}</code></div>
      <div>Policy digest<code>{v.digest}</code></div>
      {v.predecessor&&<div>Predecessor · {prior?.name}<code>{v.predecessor}</code></div>}
    </div>
    <details open={v.status==='pending'}><summary>Signer enrollment · {v.approvals.length} of {v.signers.length}</summary>
      {v.signers.map(id=><div className="tv-entry" key={id}><bdi>{org.members.find(m=>m.id===id)?.name??'Former officer'}</bdi> · {v.approvals.includes(id)?'Confirmed':'Awaiting confirmation'}<code>{id}</code></div>)}
      {prior&&<div className="tv-entry">Predecessor approvals · {v.succession.length} of {prior.threshold}
        {v.succession.map(id=><code key={id}>{id}</code>)}</div>}
      <div className="tv-entry">Proposed {date(v.createdAt)} by<code>{v.creator}</code></div>
    </details>
    {v.status==='pending'&&signer&&!v.approvals.includes(user)&&<Enrollment v={v} kind="approve" execute={execute} busy={busy}/>}
    {v.status==='pending'&&prior?.signers.includes(user)&&!v.succession.includes(user)&&<Enrollment v={v} kind="succeed" execute={execute} busy={busy}/>}
    {v.status==='frozen'&&org.owner&&<div><button className="btn" disabled={busy} onClick={replace}>Propose successor</button></div>}
    {v.status==='active'&&v.purpose==='revenue'&&<a href="#/market">Open marketplace <ArrowUpRight size={14}/></a>}
    {(org.owner||signer)&&['active','pending'].includes(v.status)&&<details><summary>Emergency freeze</summary>
      <form className="stack tv-inset" onSubmit={e=>{
        e.preventDefault()
        const reason=field(new FormData(e.currentTarget),'reason')
        if(reason)void execute('freeze',{id:v.id,digest:v.digest,reason},'Vault frozen. Review any outstanding invoices.')
      }}>
        <p>This blocks new activity in Zweb. A freeze cannot disable external key shares or recall payments. A replacement requires a new ceremony.</p>
        <label>Reason for freeze<input required name="reason" maxLength={240}/></label>
        <div><button className="btn danger" disabled={busy}>Freeze vault</button></div>
      </form>
    </details>}
  </article>
}

function Income({vaults,rows}:{vaults:Vault[],rows:Revenue[]}){
  const receipts=rows.filter(r=>vaults.some(v=>v.id===r.vault))
  return <div className="stack"><div className="card stack tv-panel">
    <div><p className="eyebrow">Confirmed receipts</p><h2>{amount(receipts.reduce((n,r)=>n+BigInt(r.amount),0n))}</h2></div>
    <p>This total includes incoming purchases across this organization. Check the external wallet for available funds and outgoing payments.</p>
    {vaults.map(v=><div className="page-head" key={v.id}><bdi>{v.name}</bdi><strong>{amount(receipts.filter(r=>r.vault===v.id).reduce((n,r)=>n+BigInt(r.amount),0n))}</strong></div>)}
  </div>
  {!receipts.length&&<p>No settled purchases yet.</p>}
  {receipts.map(r=><details key={r.invoice} className="card tv-panel"><summary>{amount(r.amount)} · {vaults.find(v=>v.id===r.vault)?.name} · {date(r.at)}</summary>
    <div className="tv-entry">{r.kind} · {r.confirmations} confirmations at settlement<code>{r.id}</code></div>
    <div className="tv-entry">Invoice<code>{r.invoice}</code></div><div className="tv-entry">Transaction<code>{r.transaction}</code></div></details>)}
  </div>
}
function Workspace({data,org,user,refresh}:{data:Status,org:Org,user:string,refresh:()=>Promise<void>}){
  const [tab,view]=useState<typeof tabs[number]>('Vaults')
  const [creating,create]=useState<string>()
  const [busy,setBusy]=useState(false)
  const lock=useRef(false)
  const [notice,tell]=useState('')
  const [error,fail]=useState('')
  const vaults=data.vaults.filter(v=>v.realm===org.realm)
  const selected=vaults.find(v=>v.id===creating)
  const execute:Execute=async(op,input,message)=>{
    if(lock.current)return false
    lock.current=true;setBusy(true);fail('');tell('')
    try{
      await command(base+op,input)
      tell(message)
      await refresh()
      return true
    }catch(e){fail(errorMessage(e));return false}
    finally{lock.current=false;setBusy(false)}
  }
  const editor=useRef<HTMLDivElement>(null)
  function start(id:string){
    create(id);fail('');tell('')
    requestAnimationFrame(()=>editor.current?.scrollIntoView({block:'start'}))
  }
  return <div className="stack">
    <nav className="tv-tabs" aria-label="Vault sections">{tabs.map(t=><button key={t} disabled={busy} aria-current={tab===t?'page':undefined}
      onClick={()=>{view(t);create(undefined);fail('');tell('')}}>{t}</button>)}</nav>
    {notice&&<p role="status">{notice}</p>}
    {error&&<p role="alert">{error}</p>}
    {tab==='Vaults'&&<>
      <div className="page-head" ref={editor}><h2>{vaults.length} registered {vaults.length===1?'vault':'vaults'}</h2>
        {org.owner&&creating===undefined&&<button className="btn primary" disabled={busy} onClick={()=>start('')}><Plus size={16}/>Register vault</button>}</div>
      {org.owner&&creating!==undefined&&(!creating||selected?.status==='frozen')&&<Create key={creating} org={org} prior={selected} busy={busy} execute={execute} close={()=>create(undefined)}/>}
      {!vaults.length&&creating===undefined&&<div className="card tv-panel tv-empty">
        <LockKeyhole size={28}/><h2>No vaults yet</h2>
        <p>Register a shielded vault to receive credential revenue. Each signer confirms the policy with a passkey. Spending still requires the external signing quorum.</p>
      </div>}
      {vaults.map(v=><VaultCard key={v.digest} v={v} org={org} prior={vaults.find(p=>p.id===v.predecessor)} user={user} busy={busy} execute={execute} replace={()=>start(v.id)}/>)}
    </>}
    {tab==='Revenue'&&<Income vaults={vaults} rows={data.revenues}/>}
    {tab==='Payments'&&(!vaults.length?<p>Register a vault before requesting a payment.</p>:vaults.map(v=>
      <Disbursement key={v.id} vault={v} payments={data.payments} userId={user} owner={org.owner} observerReady={data.observerReady} chainHeight={data.chainHeight} refresh={refresh}/>))}
  </div>
}
function Registry({user}:{user:string}){
  const [data,show]=useState<Status>()
  const [realm,select]=useState('')
  const [error,fail]=useState('')
  const seq=useRef(0)
  async function refresh(){
    const ticket=++seq.current
    try{
      const current:Status=await api(base+'status')
      if(current.currentUser!==user)throw Error('Account changed. Reload to continue.')
      if(ticket===seq.current){show(current);fail('')}
    }catch(e){if(ticket===seq.current){show(undefined);fail(errorMessage(e))}throw e}
  }
  useEffect(()=>{void refresh().catch(()=>{});return ()=>{seq.current++}},[])
  const org=data?.organizations.find(o=>o.realm===realm)??data?.organizations[0]
  return <section className="tv stack">
    <div className="page-head">
      <div><div className="eyebrow">Organization treasury</div><h1>Provider vaults</h1></div>
      <button className="btn" onClick={()=>void refresh().catch(()=>{})}><RefreshCw size={15}/>Refresh</button>
    </div>
    {error&&<p role="alert">{error}</p>}
    {!error&&!data&&<p role="status">Loading vaults…</p>}
    {data&&(!org?<div className="card tv-panel tv-empty"><LockKeyhole size={28}/><h2>Officer access required</h2>
      <p>Create an organization or join as an owner, board member, director or custodian to manage its vaults.</p>
      <a href="#/home">My wallet</a></div>:<>
      <label>Organization<select value={org.realm} onChange={e=>select(e.target.value)}>{data.organizations.map(o=><option value={o.realm} key={o.realm}>{o.name} · {o.realm}</option>)}</select></label>
      <Workspace key={org.realm} org={org} data={data} user={user} refresh={refresh}/>
    </>)}
  </section>
}
export default function Treasuries({user}:{user:{id:string}}){return <Registry key={user.id} user={user.id}/>}
