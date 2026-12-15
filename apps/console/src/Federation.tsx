import {errorMessage} from './errors'
import {useEffect,useRef,useState} from 'react'
import {ArrowUpRight,Check,Copy,Fingerprint,Globe2,Inbox,RefreshCw,Send,ShieldCheck} from 'lucide-react'
import './federation.css'
import OpenID,{type SessionProps} from './OpenID'

type Card={origin:string,alias:string,pin:string,did:string,sequence:number}
type Review={title:string,op:string,input:object,summary:string,card?:Partial<Card>}
type Peer=Card&{id:string,suspended:boolean,frozen?:boolean}
type Item={id:string,type:string,expiresAt:string}
type Envelope=Item&{peerId:string,purpose:string,status:string,receipt?:unknown,decision?:unknown,attempts?:number,claim?:unknown,checkedAt?:string}
type List={enabled:boolean,allowedOrigins:string[],card:Card|null,peers:Peer[],credentials:Item[],outbox:Envelope[],inbox:Envelope[]}
const base='/api/federation/'
const time=(value:string)=>new Date(value).toLocaleString()
function Identity({card}:{card:Partial<Card>}){
  return <dl className="fed-card">
    <dt>Origin</dt><dd>{card.origin}</dd>
    <dt>Alias</dt><dd>{card.alias}</dd>
    <dt>Root fingerprint</dt><dd>{card.pin}</dd>
    {card.did&&<><dt>Transport · v{card.sequence}</dt><dd>
      <details><summary>ML-DSA-65 signing DID</summary>{card.did}</details>
    </dd></>}
  </dl>
}
// The service verifies peer receipts before returning them. Only show a
// recognized decision stage and retain the complete token for inspection.
function decisionLabel(receipt:unknown){
  if(typeof receipt==='string')try{
    const encoded=receipt.split('.')[1].replaceAll('-','+').replaceAll('_','/')
    const {stage}=JSON.parse(atob(encoded))
    if(stage==='accepted')return 'Partner accepted'
    if(stage==='declined')return 'Partner declined'
  }catch{}
  return 'Signed decision'
}
function Json({title,value}:{title:string,value:unknown}){
  return value?<details><summary>{title}</summary><pre>{JSON.stringify(value,null,2)}</pre></details>:null
}
export default function Federation({user,api,command}:SessionProps&{user:{id:string}}){
  const [openID,set]=useState(false)
  return <div className="fed stack">
    <div className="page-head"><h1>Exchange</h1>
      <div className="row" role="group" aria-label="Exchange method">
        <button className={'btn small'+(!openID?' primary':'')} aria-pressed={!openID} onClick={()=>set(false)}>Trusted partners</button>
        <button className={'btn small'+(openID?' primary':'')} aria-pressed={openID} onClick={()=>set(true)}>OpenID</button>
      </div>
    </div>
    {openID?<OpenID key={user.id} {...{api,command}}/>:<Session key={user.id} {...{api,command}}/>}
  </div>
}
function Session({api,command}:SessionProps){
  const [data,show]=useState<List>()
  const [pending,busy]=useState(false)
  const [error,report]=useState('')
  const [message,notice]=useState('')
  const [review,setReview]=useState<Review|null>(null)
  const dialog=useRef<HTMLDialogElement>(null)
  const lock=useRef(false)
  const [incoming,paste]=useState('')
  const [peerId,selectPeer]=useState('')
  const [credentialId,selectItem]=useState('')
  const [purpose,edit]=useState('')
  async function run(fn:()=>Promise<void>){
    if(lock.current)return
    lock.current=true;busy(true);report('');notice('')
    try{await fn()}catch(e){report(errorMessage(e)||'Request failed. Check your connection and refresh.')}
    finally{lock.current=false;busy(false)}
  }
  const load=(op='list',body={})=>run(async()=>{
    const result=await api(base+op,body)
    show(result?.peers?result:await api(base+'list',{}))
    if(op!=='list')notice('Updated exchange history. Check the current status below.')
  })
  useEffect(()=>{load()},[])
  function confirm(title:string,op:string,input:object,summary:string,card?:Partial<Card>){
    report('');notice('');setReview({title,op,input,summary,card})
    dialog.current?.showModal()
  }
  function sign(){
    if(!review)return
    run(async()=>{
      const {op,input}=review
      const result=await command(base+op,input)
      show(result)
      if(op==='trust')paste('')
      if(op==='send'){selectItem('');edit('')}
      dialog.current?.close()
      notice(op==='send'?'Exchange recorded. Check the outbox for delivery and the partner’s decision.':'Signed change recorded.')
    })
  }
  function trust(){
    try{
      const card=JSON.parse(incoming.trim())
      const {origin,alias,pin}=card
      if(!data?.allowedOrigins.includes(origin))throw Error('This origin is outside the operator’s allowlist.')
      if(typeof alias!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(alias)||typeof pin!=='string'||!/^sha256:[a-f0-9]{64}$/.test(pin))
        throw Error('Check the alias and root fingerprint on the partner card.')
      confirm('Trust partner','trust',{origin,alias,pin},'Compare the origin, alias and root fingerprint through an independent channel before trusting this partner.',{origin,alias,pin})
    }catch(e){report(e instanceof SyntaxError||e instanceof TypeError?'Paste a complete JSON partner card.':errorMessage(e))}
  }
  const card=data?.card
  const active=data?.peers.filter(p=>!p.suspended&&!p.frozen)??[]
  const partner=active.find(p=>p.id===peerId)
  const credential=data?.credentials.find(c=>c.id===credentialId)
  const disabled=pending||!data?.enabled
  function log(rows:Envelope[],inbound:boolean){
    return <section className="card stack">
      <h2>{inbound?<Inbox size={19}/>:<Send size={19}/>} {inbound?'Inbox':'Outbox'} <span className="badge">{rows.length}</span></h2>
      {!rows.length&&<p className="muted">{inbound?'Received claims will appear here.':'Sent claims and delivery receipts will appear here.'}</p>}
      {rows.map(row=>{
        const peer=data?.peers.find(p=>p.id===row.peerId)
        const blocked=disabled||!peer||peer.suspended||peer.frozen
        return <article key={row.id} className="stack">
          <div className="page-head"><h3>{row.type}</h3><span className="badge">{row.status}</span></div>
          <p>{inbound?'From':'To'} {peer?.origin} · {peer?.alias||row.peerId}</p>
          <p><b>Purpose</b> · <bdi>{row.purpose}</bdi></p>
          <small>{inbound?'Claim expires':'Delivery deadline'} {time(row.expiresAt)} {row.checkedAt&&' · Checked '+time(row.checkedAt)} {row.attempts!=null&&' · Attempts '+row.attempts}</small>
          <Json title="Claim details" value={row.claim}/>
          <Json title="Delivery receipt" value={row.receipt}/>
          <Json title={inbound?'Signed decision':decisionLabel(row.decision)} value={row.decision}/>
          <div className="row">
            {inbound&&row.status==='pending'&&[true,false].map(accept=>
              <button key={String(accept)} className={accept?'btn primary':'btn'} disabled={blocked} onClick={()=>confirm(accept?'Accept claim':'Decline claim','decide',{id:row.id,accept},row.type+' · '+row.purpose+' · '+row.id,peer)}>{accept?'Accept':'Decline'}</button>)}
            {inbound&&!['declined','revoked'].includes(row.status)&&<button className="btn" disabled={blocked} onClick={()=>load('refresh',{id:row.id})}>Check status</button>}
            {!inbound&&row.status!=='expired'&&!row.decision&&<button className="btn" disabled={blocked} onClick={()=>load('retry',{id:row.id})}>{row.status==='delivered'?'Check decision':'Retry delivery'}</button>}
          </div>
        </article>
      })}
    </section>
  }
  return <div className="fed stack">
    <div className="page-head"><h2>Federation</h2><button className="btn" disabled={pending} onClick={()=>load()}><RefreshCw size={15}/>Refresh</button></div>
    {error&&!review&&<p className="fed-error" role="alert">{error}</p>}
    {message&&<p className="fed-info" role="status"><Check size={16}/> {message}</p>}
    {!data&&pending&&<p>Checking connections…</p>}
    {data&&<>
      <section className="card stack">
        <h2><Globe2 size={19}/> Your connection card</h2>
        {!data.enabled&&<p className="fed-warning">Exchange is disabled. Your operator must configure an HTTPS origin and allow at least one partner origin.</p>}
        {card?<><p>Share this public card with a partner you know. Both sides must verify their partner independently.</p>
          <Identity card={card}/>
          <p>Partners verify this signing DID and your ML-KEM-768 encryption key against the root fingerprint. Rotation changes both keys and the DID. Your <a href="#/identity">portable DID</a> has its own key.</p>
          <div className="row">
            <button className="btn" disabled={pending} onClick={()=>run(async()=>{
              const {origin,alias,pin,did,sequence}=card
              await navigator.clipboard.writeText(JSON.stringify({origin,alias,pin,did,sequence}))
              notice('Public card copied.')
            })}><Copy size={16}/>Copy card</button>
            <button className="btn" disabled={disabled} onClick={()=>confirm('Rotate transport DID','rotate',{},'Replace your transport identifier while retaining the same trusted root. Share the updated card with your partners.',card)}>Rotate transport DID</button>
          </div>
          <Json title="View card JSON" value={{origin:card.origin,alias:card.alias,pin:card.pin,did:card.did,sequence:card.sequence}}/>
        </>:<><p>Create a public connection card to exchange limited credential claims with trusted partners.</p>
          {data.enabled&&<div><button className="btn primary" disabled={disabled} onClick={()=>confirm('Create connection card','enable',{},'Set up the alias, root and transport identifier for this workspace account.')}>Create connection card</button></div>}</>}
      </section>
      {card&&<>
        <section className="card stack">
          <h2><ShieldCheck size={19}/> Trusted partners</h2>
          {data.enabled&&<form className="stack" onSubmit={e=>{e.preventDefault();trust()}}>
            <label>Partner card JSON<textarea value={incoming} onChange={e=>paste(e.target.value)} maxLength={8000} spellCheck={false} required/></label>
            <div><button className="btn" disabled={disabled||!incoming.trim()}>Review partner</button></div>
            <span className="muted">Allowed origins · {data.allowedOrigins.join(', ')}</span>
          </form>}
          {data.peers.map(p=><article key={p.id} className="stack">
            <div className="page-head"><h3>{p.origin}</h3><span className="badge">{p.frozen?'Frozen':p.suspended?'Suspended':'Trusted'}</span></div>
            <Identity card={p}/>
            {p.frozen&&<p className="fed-warning">Transport verification failed. Resolve the conflicting history with your operator before resuming.</p>}
            <div><button className="btn" disabled={disabled||p.frozen} onClick={()=>confirm(p.suspended?'Resume exchanges':'Suspend exchanges','suspend',{peerId:p.id,suspended:!p.suspended},p.suspended?'Verify this partner again before resuming.':'Previous disclosures cannot be withdrawn by suspending this partner.',p)}>{p.suspended?'Resume':'Suspend'}</button></div>
          </article>)}
        </section>
        {active.length>0&&data.enabled&&<section className="card stack">
          <h2><ArrowUpRight size={20}/> Share a claim</h2>
          {!data.credentials.length?<p className="muted">Request an active credential in Credentials first.</p>:<form className="stack" onSubmit={e=>{
            e.preventDefault()
            if(partner&&credential)confirm('Send claim','send',{peerId,credentialId,purpose:purpose.trim()},'Disclose '+credential.type+' expiring '+time(credential.expiresAt)+' for “'+purpose.trim()+'”. The recipient receives an attestation of type and expiry. This workspace service keeps the full JWT.',partner)
          }}>
            <label>Partner<select required value={peerId} onChange={e=>selectPeer(e.target.value)}><option value="">Select partner</option>{active.map(p=><option value={p.id} key={p.id}>{p.origin} · {p.alias}</option>)}</select></label>
            <label>Credential<select required value={credentialId} onChange={e=>selectItem(e.target.value)}><option value="">Select credential</option>{data.credentials.map(c=><option value={c.id} key={c.id}>{c.type} · {c.id}</option>)}</select></label>
            <label>Purpose<input maxLength={200} required value={purpose} onChange={e=>edit(e.target.value)}/></label>
            <div><button className="btn primary" disabled={disabled||!partner||!credential||purpose.trim().length<3}>Review disclosure</button></div>
          </form>}
        </section>}
        {log(data.inbox,true)}
        {log(data.outbox,false)}
      </>}
    </>}
    <dialog ref={dialog} onClose={()=>{setReview(null);report('')}} onCancel={e=>{if(pending)e.preventDefault()}} aria-labelledby="fed-review">
      {review&&<div className="stack"><h2 id="fed-review">{review.title}</h2><p><bdi>{review.summary}</bdi></p>
        {review.card&&<Identity card={review.card}/>}
        {error&&<p role="alert" className="fed-error">{error}</p>}
        <div className="row"><button className="btn" disabled={pending} onClick={()=>dialog.current?.close()}>Cancel</button>
          <button className="btn primary" disabled={pending} onClick={sign}><Fingerprint size={16}/>{pending?'Confirm on device':'Sign with passkey'}</button></div>
      </div>}
    </dialog>
  </div>
}
