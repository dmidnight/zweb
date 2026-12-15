import {useEffect, useRef, useState} from 'react'
import {CheckCircle2, Copy, Download, Fingerprint, Globe, KeyRound, RefreshCw, RotateCw, ShieldCheck} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import {api, ceremony} from './session'
import {errorMessage} from './errors'
import './identity.css'

type KeyEntry = {version:number, at:string, kid:string, publicKeyJwk:JsonWebKey, proof:unknown}
type IdentityRecord = {
  did:string, url:string, local:boolean, version:number,
  document:{id:string}, history:KeyEntry[]
}
type Profile = {identity:IdentityRecord|null}
const pretty = (data:unknown)=>JSON.stringify(data,null,2)

function download(name:string, data:unknown){
  const url=URL.createObjectURL(new Blob([pretty(data)+'\n'],{type:'application/json'}))
  const a=document.createElement('a')
  a.download=name
  a.href=url
  a.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

// Resolve the actual public URL without session cookies or wallet headers.
function Resolution({record}:{record:IdentityRecord}){
  const [attempt,retry]=useState(0)
  const [result,setResult]=useState<{ok:boolean,message:string}>()
  useEffect(()=>{
    const controller=new AbortController()
    async function check(){
      const url=new URL(record.url)
      const expected='did:web:'+location.host.replace(':','%3A')+':'+url.pathname.slice(1,-'/did.json'.length).replaceAll('/',':')
      if(url.origin!==location.origin || url.username || url.password || url.search || url.hash ||
         !/^\/identities\/[A-Za-z0-9_-]+\/did\.json$/.test(url.pathname) || record.did!==expected)
        throw Error('The document URL does not match this DID.')
      const response=await fetch(url,{credentials:'omit',cache:'no-store',redirect:'error',
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(10000)])})
      if(!response.ok)throw Error('The document request returned HTTP '+response.status+'.')
      const document=await response.json()
      if(document?.id!==record.did || hash(document)!==hash(record.document))
        throw Error('The public document differs from the workspace record. Reload the identity before sharing it.')
      if(!controller.signal.aborted)setResult({ok:true,message:record.local?'Local document matches':'Document matches'})
    }
    check().catch(e=>{
      if(!controller.signal.aborted)setResult({ok:false,message:'Resolution failed. '+errorMessage(e)})
    })
    return ()=>controller.abort()
  },[record,attempt])
  return <div className="did-resolution stack">
    <div className="page-head">
      <div role="status" className={result?.ok?'did-match':result?'did-failure':''}>
        {result?.ok&&<CheckCircle2 size={17}/>} {result?.message??'Checking resolution…'}
      </div>
      <button className="btn small" disabled={!result} onClick={()=>{setResult(undefined);retry(n=>n+1)}}><RefreshCw size={14}/>Check resolution</button>
    </div>
    <code>{record.url}</code>
    <p>This browser checks the entire document without signing in. Other networks may have different access.</p>
  </div>
}

function KeyHistory({record}:{record:IdentityRecord}){
  return <section className="card stack">
    <div className="page-head"><h2>Key history</h2>
      <button className="btn small" onClick={()=>download('did-history-v'+record.version+'.json',record)}><Download size={15}/>Export history</button>
    </div>
    <p>Keep a copy of the signed history to compare future keys. The public document shows only the current key.</p>
    <ol>{record.history.toSorted((a,b)=>b.version-a.version).map(key=>
      <li key={key.version}>
        <details>
          <summary>Version {key.version} · {key.version===record.version?'Current':'Retired'} <time dateTime={key.at}>{new Date(key.at).toLocaleString()}</time></summary>
          <pre>{pretty(key)}</pre>
        </details>
      </li>)}
    </ol>
  </section>
}

function Controls({record,onChange}:{record:IdentityRecord|null,onChange:(data:Profile)=>void}){
  const dialog=useRef<HTMLDialogElement>(null)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const version=record?.version??0
  async function confirm(){
    if(busy)return
    setBusy(true)
    setError('')
    try{
      const path=record?'/api/identity/rotate':'/api/identity/create'
      const digest=hash(['web5.identity.v1',path,location.origin,version])
      const {approvalId}=await ceremony('approve',{digest})
      const data:Profile=await api(path,{version,approvalId})
      dialog.current?.close()
      onChange(data)
    }catch(e){
      setError(e instanceof Error && ['AbortError','NotAllowedError'].includes(e.name)
        ?'Passkey approval was cancelled.':errorMessage(e))
    }finally{setBusy(false)}
  }
  if(version>=128)return <strong>Key history full · 128 versions</strong>
  return <>
    <button className="btn primary" onClick={()=>{setError('');dialog.current?.showModal()}}>
      {record?<><RotateCw size={16}/>Rotate key</>:<><Fingerprint size={17}/>Create DID</>}
    </button>
    <dialog className="w5-dialog did-confirm" ref={dialog} aria-labelledby="did-question" onCancel={e=>{if(busy)e.preventDefault()}}>
      <div className="stack">
        <h2 id="did-question">{record?'Replace your signing key?':'Publish a DID document?'}</h2>
        {record?<>
          <code>{record.did}</code>
          <p>Version {version+1} will replace the public key in version {version}. Your DID and passkeys stay the same. Anyone using a saved document will need to fetch it again.</p>
          <p>Export your history to preserve the old key for checking earlier signatures. Rotation cannot recover a lost key.</p>
        </>:<>
          <p>Anyone who can reach <b>{location.origin}</b> and knows the URL can read and save your DID and public key. Reusing this DID lets others link your activity.</p>
          <p>The host serves the document and manages its signing key. Approve publication with your passkey and this browser’s workspace key. Your name and passkey stay private.</p>
          {location.hostname==='localhost'&&<p className="did-warning">Development only. This address uses localhost. You cannot move this DID to another domain.</p>}
        </>}
        {error&&<p role="alert">{error}</p>}
        <div className="row">
          <button className="btn primary" disabled={busy} onClick={confirm}><Fingerprint size={16}/>{busy?'Awaiting approval…':'Confirm with passkey'}</button>
          <button className="btn" disabled={busy} onClick={()=>dialog.current?.close()}>Cancel</button>
        </div>
      </div>
    </dialog>
  </>
}

export default function Identity({user}:{user:{id:string}}){
  const [data,setData]=useState<Profile>()
  const [error,report]=useState('')
  const [copy,setCopy]=useState('')
  const [attempt,retry]=useState(0)
  useEffect(()=>{
    const controller=new AbortController()
    setData(undefined)
    report('')
    async function load(){
      const response=await fetch('/api/identity',{headers:{'X-Web5-User':user.id},redirect:'error',cache:'no-store',signal:controller.signal})
      const result=await response.json()
      if(!response.ok)throw Error(result.error||'Unable to load identity.')
      if(!controller.signal.aborted)setData(result)
    }
    load().catch(e=>{if(!controller.signal.aborted)report(errorMessage(e))})
    return ()=>controller.abort()
  },[user.id,attempt])
  const record=data?.identity
  const local=record?.local??location.hostname==='localhost'
  const active=record?.history.find(k=>k.version===record.version)
  return <div className="stack did-page">
    <div><div className="eyebrow">Hosted workspace</div><h1>Hosted identity</h1><a href="#/identity">Return to portable identities</a></div>
    {error?<div role="alert">{error} <button className="btn" onClick={()=>retry(n=>n+1)}>Retry</button></div>
    :record===undefined?<p role="status">Loading identity…</p>:<>
      <section className="card stack">
        <div className="page-head">
          <div className="row"><span className="did-icon"><Globe size={22}/></span>
            <div><h2>did:web</h2><p>{record?'Version '+record.version:'No hosted DID yet'}</p></div>
          </div>
          <Controls record={record} onChange={setData}/>
        </div>
        {local&&<p className="did-warning">Development only · Local {location.protocol==='http:'?'HTTP':'HTTPS'} works on this machine. Public did:web resolution requires HTTPS on a reachable domain.</p>}
        {record?<>
          <div className="did-id page-head">
            <code>{record.did}</code>
            <button className="btn small" onClick={async()=>{
              try{await navigator.clipboard.writeText(record.did);setCopy('Copied')}
              catch{setCopy('Select the DID to copy it manually.')}
            }}><Copy size={15}/>Copy DID</button>
            <span role="status">{copy}</span>
          </div>
          <Resolution key={record.version} record={record}/>
          <div className="stack did-key">
            <h3><KeyRound size={17}/> Current signing key · ML-DSA-65</h3>
            <code>{active?.kid}</code>
            {active&&<p>Public key fingerprint <code>{hash(active.publicKeyJwk)}</code></p>}
            <p>The workspace operator manages this key. Rotating it updates the document at the same address. The domain operator controls what others see.</p>
          </div>
        </>:<>
          <p>A decentralized identifier (DID) points to a document with your public signing key. You can replace the key and keep the same identifier while this host serves the document.</p>
          <p>Publishing is optional. This host manages your ML-DSA-65 signing key. Anyone who knows your DID can link its uses and read the document if they can reach the host.</p>
        </>}
      </section>
      {record&&<>
        <section className="card stack">
          <div className="page-head"><h2>DID document</h2>
            <button className="btn small" onClick={()=>download('did.json',record.document)}><Download size={15}/>Download document</button>
          </div>
          <pre id="identity-json" tabIndex={0} aria-label="DID document JSON">{pretty(record.document)}</pre>
        </section>
        <KeyHistory record={record}/>
      </>}
      <section className="card stack">
        <h2><ShieldCheck size={19}/> Other keys</h2>
        <p>Passkeys confirm your presence. This browser’s workspace key signs changes. <a href="#/security">Link a second device</a> before clearing browser data.</p>
        <p><a href="#/federation">Exchange</a> uses separate keys. A did:jwk embeds its public key, so replacing that key changes the identifier. Rotating this hosted DID key leaves exchange keys, existing credentials and your <a href="/">local wallet</a> unchanged.</p>
      </section>
    </>}
  </div>
}
