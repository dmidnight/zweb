import {errorMessage} from './errors'
import {useEffect,useRef,useState} from 'react'
import {Copy,Fingerprint,RefreshCw,ShieldCheck} from 'lucide-react'

const base='/api/openid/'
const time=(value:string)=>new Date(value).toLocaleString()
type Item={id:string,type:string,expiresAt:string}
type Imported=Item&{issuer:string,jwt:string}
type Request={id:string,issuer:string,status:string,expiresAt:string,verifiedAt?:string,subject?:string}
type Directory={enabled:boolean,issuerPin:string,allowedOrigins:string[],credentials:Item[],imported:Imported[],requests:Request[]}
type Preview={kind:'offer'|'request',origin:string,type:string,issuer?:string}
type Invitation={uri:string,txCode?:string,expiresAt:string}
function metadata(c:Imported){
  if(typeof c.jwt!=='string'||c.jwt.split('.').length!==3)return null
  const part=c.jwt.split('.')[1].replaceAll('-','+').replaceAll('_','/')
  try{return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(part),ch=>ch.charCodeAt(0))))}
  catch{return null}
}

export type SessionProps=Pick<typeof import('./session'),'api'|'command'>
export default function OpenID({api,command}:SessionProps){
  const [data,show]=useState<Directory>()
  const [error,report]=useState('')
  const [notice,inform]=useState('')
  const [pending,wait]=useState(false)
  const [uri,edit]=useState('')
  const [txCode,enter]=useState('')
  const [preview,review]=useState<Preview>()
  const [id,select]=useState('')
  const [credentialId,offer]=useState('')
  const [issuer,request]=useState('')
  const [share,display]=useState<Invitation>()
  const [reveal,expose]=useState(false)
  const [consent,agree]=useState(false)
  const lock=useRef(false)
  async function run(fn:()=>Promise<void>){
    if(lock.current)return
    lock.current=true;wait(true);report('');inform('')
    try{await fn()}catch(e){report(errorMessage(e)||'Unable to complete this request.')}
    finally{wait(false);lock.current=false}
  }
  async function load(){show(await api(base+'list',{}))}
  useEffect(()=>{run(load)},[])
  function clear(){
    edit('');review(undefined);select('');enter('');agree(false)
    report('');inform('')
  }
  function copy(value:string){run(async()=>{
    await navigator.clipboard.writeText(value)
    inform('Copied. Share only with the intended recipient.')
  })}
  const imported=data?.imported.filter(c=>c.type===preview?.type&&Date.parse(c.expiresAt)>Date.now()&&
    (!preview?.issuer||preview.issuer===c.issuer))||[]
  const credential=imported.find(c=>c.id===id)
  const claims=credential&&metadata(credential)
  const enrollment=data?.credentials.filter(c=>c.type==='PasskeyEnrollmentCredential'&&Date.parse(c.expiresAt)>Date.now())||[]
  function accept(){
    if(!preview||!consent||!data?.enabled)return
    run(async()=>{
      if(preview.kind==='offer'){
        await command(base+'import',{uri,txCode:txCode.trim()})
        clear();inform('Credential imported. Review it below.')
      }else{
        if(!claims||!credential||Date.parse(credential.expiresAt)<=Date.now())throw Error('Select an active credential.')
        const result=await command(base+'share',{uri,id:credential.id})
        if(!result?.verified)throw Error('Verification is unconfirmed. Check with the recipient before trying again.')
        clear();inform('The verifier confirmed your presentation.')
      }
      await load()
    })
  }
  return <div className="stack">
    <div className="page-head">
      <h2><ShieldCheck size={18}/> OpenID credential exchange</h2>
      <button className="btn" disabled={pending} onClick={()=>run(load)}><RefreshCw size={15}/>Refresh</button>
    </div>
    {error&&<p className="fed-error" role="alert">{error}</p>}
    {notice&&<p className="fed-info" role="status">{notice}</p>}
    {!data&&pending&&<p>Loading trusted issuers…</p>}
    {data&&!data.enabled&&<p className="fed-warning">OpenID exchange is disabled. Your operator must configure HTTPS and trusted partner origins.</p>}
    {data?.enabled&&<p>Use a paired service that supports ML-DSA-65. Verify the issuer fingerprint with your partner before exchanging credentials.</p>}
    {data?.issuerPin&&<details className="card" style={{padding:16}}><summary>Local issuer fingerprint</summary><pre>{data.issuerPin}</pre></details>}
    {data?.enabled&&<>
      <section className="card stack">
        <h3>Receive a credential or present proof</h3>
        {!preview?<form className="stack" onSubmit={e=>{
          e.preventDefault()
          run(async()=>{
            const link=uri.trim()
            const intent=await api(base+'preview',{uri:link})
            if(!['offer','request'].includes(intent.kind)||!data.allowedOrigins.includes(intent.origin)||intent.type!=='PasskeyEnrollmentCredential')
              throw Error('Unsupported exchange. Confirm the request with your partner.')
            edit(link);review(intent)
          })
        }}>
          <label>Offer or presentation request URI<input type="password" maxLength={16384} disabled={pending} value={uri} spellCheck={false} autoComplete="off" required onChange={e=>edit(e.target.value)}/></label>
          <div><button className="btn" disabled={pending||!uri.trim()}>Review request</button></div>
        </form>:<>
          <dl className="fed-card">
            <dt>{preview.kind==='offer'?'Issuer':'Verifier'}</dt><dd>{preview.origin}</dd>
            <dt>Credential</dt><dd>{preview.type}</dd>
            {preview.kind==='request'&&preview.issuer&&<><dt>Required issuer</dt><dd>{preview.issuer}</dd></>}
          </dl>
          {preview.kind==='offer'?<>
            <p>The issuer will receive the offer and transaction code. This workspace service stores the credential and can read its contents.</p>
            <label>Transaction code (8 digits)<input type="password" value={txCode} disabled={pending} inputMode="numeric" maxLength={8} autoComplete="off" onChange={e=>enter(e.target.value)}/></label>
          </>:<>
            {!imported.length?<p className="fed-warning">This workspace has no matching imported credential. Import one from the requested issuer first.</p>:
            <label>Imported credential<select value={id} disabled={pending} onChange={e=>{select(e.target.value);agree(false)}}>
              <option value="">Select a credential</option>
              {imported.map(c=><option key={c.id} value={c.id}>{c.issuer} · {c.id}</option>)}
            </select></label>}
            {credential&&<>
              <p className="fed-warning">The verifier receives the full signed credential. It can retain and correlate the subject identifier and other fields. Check the recipient independently.</p>
              {claims?<details open><summary>Claims to share</summary><pre tabIndex={0} aria-label="Claims to share" style={{maxHeight:'24rem',overflow:'auto'}}>{JSON.stringify(claims,null,2)}</pre></details>:<p role="alert">Unable to display this credential. Sharing is blocked.</p>}
            </>}
          </>}
          <label className="oid-consent"><input type="checkbox" checked={consent} disabled={pending} onChange={e=>agree(e.target.checked)}/>
            <span>I expected this request and approve {preview.kind==='offer'?'importing from':'sending these claims to'} <bdi>{preview.origin}</bdi>.</span></label>
          <div className="row">
            <button className="btn primary" disabled={pending||!consent||(preview.kind==='offer'?!/^\d{8}$/.test(txCode):!claims)} onClick={accept}><Fingerprint size={16}/>{preview.kind==='offer'?'Sign and import':'Sign and present'}</button>
            <button className="btn" disabled={pending} onClick={clear}>Cancel</button>
          </div>
        </>}
      </section>
      {share?<section className="card stack">
        <h3>{share.txCode?'Credential offer':'Presentation request'}</h3>
        <p>Expires {time(share.expiresAt)}. Closing this panel clears the link from this view.</p>
        <label>Private URI<input type="password" readOnly value={share.uri} onFocus={e=>e.target.select()}/></label>
        <div><button className="btn" disabled={pending} onClick={()=>copy(share.uri)}><Copy size={16}/>Copy private URI</button></div>
        {share.txCode&&<>
          <p className="fed-warning">Deliver the transaction code through a separate trusted channel. Anyone with both values can redeem the offer.</p>
          <label>Private transaction code<input readOnly type={reveal?'text':'password'} value={share.txCode}/></label>
          <div><button className="btn" onClick={()=>expose(!reveal)}>{reveal?'Hide':'Reveal'} transaction code</button></div>
        </>}
        <div><button className="btn primary" onClick={()=>{expose(false);display(undefined);inform('')}}>Close private link</button></div>
      </section>:<>
        <section className="card stack">
          <h3>Offer an enrollment credential</h3>
          <p className="fed-warning">Only offer a credential to a recipient you trust. The offer lasts five minutes. Anyone with the link and code can obtain a credential they can present for up to 24 hours unless revoked.</p>
          {enrollment.length?<><label>Local credential<select disabled={pending} value={credentialId} onChange={e=>offer(e.target.value)}>
            <option value="">Select an enrollment</option>
            {enrollment.map(c=><option key={c.id} value={c.id}>{c.id} · Expires {time(c.expiresAt)}</option>)}
          </select></label>
          <div><button className="btn" disabled={pending||!enrollment.some(c=>c.id===credentialId)} onClick={()=>run(async()=>{
            display(await command(base+'offer',{credentialId}));offer('')
          })}><Fingerprint size={16}/>Sign and create offer</button></div></>:<p className="muted">Obtain an enrollment credential in Credentials first.</p>}
        </section>
        <section className="card stack">
          <h3>Request a presentation</h3>
          <p>Request a passkey enrollment proof from a partner. Agree on how you will use the proof before sending the request.</p>
          <label>Trusted issuer<select disabled={pending} value={issuer} onChange={e=>request(e.target.value)}>
            <option value="">Select an issuer</option>
            {data.allowedOrigins.map(origin=><option key={origin}>{origin}</option>)}
          </select></label>
          <div><button className="btn" disabled={pending||!data.allowedOrigins.includes(issuer)} onClick={()=>run(async()=>{
            display(await command(base+'request',{issuer}));request('');await load()
          })}><Fingerprint size={16}/>Sign and create request</button></div>
        </section>
      </>}
    </>}
    {data&&<>
      <section className="card stack">
        <h3>Imported credentials</h3>
        {!data.imported.length&&<p className="muted">No imported credentials.</p>}
        {data.imported.map(c=><article key={c.id} className="stack">
          <b>{c.type}</b><p>{c.issuer} · {c.id}</p><p>Expires {time(c.expiresAt)}</p>
          <details><summary>Review stored claims</summary><pre>{JSON.stringify(metadata(c),null,2)}</pre></details>
        </article>)}
      </section>
      <section className="card stack">
        <h3>Presentation requests</h3>
        {!data.requests.length&&<p className="muted">No presentation requests.</p>}
        {data.requests.map(r=><article className="stack" key={r.id}>
          <div className="page-head"><b>{r.issuer}</b><span className="badge">{r.status}</span></div>
          <p>{r.id}</p><p>{r.verifiedAt?'Verified '+time(r.verifiedAt):'Expires '+time(r.expiresAt)}</p>
          {r.subject&&<details><summary>Subject identifier</summary><pre>{r.subject}</pre></details>}
        </article>)}
      </section>
    </>}
  </div>
}
