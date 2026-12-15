import {useEffect,useMemo,useRef,useState} from 'react'
import {CheckCircle2,Cloud,Globe,HardDrive,KeyRound,LockKeyhole,Plus,RefreshCw,Search,ShieldCheck} from 'lucide-react'
import {fingerprint} from '../../../packages/dwn/index'
import {deviceKey,validOrigin,validateServices,verifyAuthority,type Service} from '../../../packages/wallet/authority'
import {info} from '../../../packages/wallet/provider'
import {publication,publish,remember,resolve,stored,type Publication,type Resolution} from '../../../packages/wallet/directory'
import {acquire,approveImport,configure,pendingImport,replicaStatus,sync} from './replicas'
import {ProviderLease} from './Lease'
import type {Wallet} from './local-vault'
import {errorMessage} from './errors'
import './providers.css'

type Props={wallet:Wallet,refresh:()=>void}
type Area='storage'|'directory'
type Message={area:Area,error:boolean,text:string}

// A static client may suggest a local node. The hint has no authority and
// causes no network activity until the user selects a specific action.
function suggestedOrigin(){
  const hint=document.querySelector<HTMLMetaElement>('meta[name="zweb-node"]')?.content
  return validOrigin(hint)?hint:validOrigin(location.origin)?location.origin:''
}
function origin(input:string){
  const value=input.trim().replace(/\/$/,'')
  if(!validOrigin(value))throw Error('Enter an HTTPS origin such as https://node.example.org, or HTTP localhost with a port.')
  return value
}
function storedRecord(did:string){
  try{return {item:stored(did),error:''}}
  catch(error){return {item:undefined,error:errorMessage(error)}}
}
function published(record:Service[],entry:Service){
  return record.some(s=>s.origin===entry.origin&&s.pin===entry.pin)
}
// Names came from an unknown writer. Keep direction overrides and hidden
// characters visible during the administrator's review.
function reviewedName(name:string){
  return JSON.stringify(name).replace(/[\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
    c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'))
}

export default function Providers({wallet,refresh}:Props){
  const [notice,say]=useState<Message>()
  const [busy,working]=useState('')
  const running=useRef<AbortController|null>(null)
  const [provider,setProvider]=useState(suggestedOrigin)
  const [candidate,inspect]=useState<Service>()
  const [trusted,trust]=useState(false)
  const [removing,remove]=useState('')
  const [reviewed,review]=useState('')
  const [gateway,setGateway]=useState(suggestedOrigin)
  const [did,lookup]=useState('')
  const [result,show]=useState<Resolution>()
  const [priorLookup,pinned]=useState(false)
  const [revision,changed]=useState(0)
  const [consent,consentTo]=useState('')
  const [withdrawing,setWithdraw]=useState<boolean>()
  const [renew,setRenew]=useState(false)
  const [selection,select]=useState<{source:string,pins:string[]}>()
  const {policy,digest}=useMemo(()=>verifyAuthority(wallet.authority),[wallet.authority])
  const key=useMemo(()=>deviceKey(wallet.seed),[wallet])
  const rights=policy.devices.find(d=>d.key===key)?.rights
  const admin=rights?.includes('admin')??false
  const canRead=rights?.includes('read')??false
  const services=policy.services
  const canAdd=admin&&services.length<8
  const hadProviders=useMemo(()=>!services.length&&[wallet.authority,...(wallet.priorEpochs??[])]
    .some(epoch=>epoch.events.some(e=>e.body.services.length)),[wallet,wallet.authority,services])
  const copies=replicaStatus(wallet)
  const held=pendingImport(wallet)
  const reviewKey=held?digest+':'+held.digest:''
  const {item:known,error:cacheError}=useMemo(()=>storedRecord(wallet.did),[wallet.did,revision])
  const record=known?.descriptor.body
  const compatible=!known||known.bundle.events.every((event,i)=>wallet.authority.bundle.events[i]?.raw===event.raw)
  const isCurrent=record?.head===policy.head&&record.services.every(s=>published(services,s))
  const canPublish=admin&&!!wallet.controller&&!cacheError&&compatible
  const withdraw=!!record&&(!services.length||(withdrawing??!record.services.length))
  const source=digest+':'+known?.descriptor.signature
  const targets=withdraw?[]:services.filter(s=>selection?.source===source?
    selection.pins.includes(s.pin):!!record&&published(record.services,s))
  const same=isCurrent&&record.services.length===targets.length&&
    record.services.every((s,i)=>s.pin===targets[i]?.pin)&&record.expires>Date.now()
  const reuse=same&&!renew
  const approval=JSON.stringify([gateway,source,targets,withdraw,reuse])
  const approved=consent===approval
  useEffect(()=>()=>running.current?.abort(),[wallet])
  useEffect(()=>{remove('');inspect(undefined);trust(false)},[digest])
  useEffect(()=>{review('')},[reviewKey])
  useEffect(()=>{consentTo('');setWithdraw(undefined);setRenew(false)},[source])
  useEffect(()=>{
    const now=Date.now()
    const deadline=Math.min(...[record?.expires??0,result?.expires??0].filter(n=>n>now))
    if(!Number.isFinite(deadline))return
    const timer=setTimeout(()=>changed(n=>n+1),Math.min(86_400_000,deadline-now+1))
    return ()=>clearTimeout(timer)
  },[record,result,revision])
  function toggleEndpoint(pin:string,checked:boolean){
    const pins=targets.map(s=>s.pin).filter(p=>p!==pin)
    if(checked)pins.push(pin)
    select({source,pins});consentTo('');setRenew(false)
  }
  function resetCandidate(){inspect(undefined);trust(false);remove('');say(undefined)}
  function message(area:Area){
    const current=notice?.area===area?notice:area==='storage'&&!busy&&copies.message?
      {text:copies.message,error:copies.pending&&!copies.message.startsWith('Pending')}:undefined
    if(!current)return null
    return <p role={current.error?'alert':'status'} aria-label={area==='storage'?'Provider status':'Directory status'}
      className={'zw-notice'+(current.error?' failed':current.text.startsWith('Pending')?' pending':'')}>{current.text}</p>
  }
  async function run(area:Area,label:string,action:(signal:AbortSignal)=>Promise<string>){
    if(running.current)return
    const control=new AbortController()
    running.current=control
    working(label);say(undefined)
    try{
      const text=await action(control.signal)
      if(!control.signal.aborted)say({area,error:false,text})
    }catch(error){
      if(!control.signal.aborted)say({area,error:true,text:errorMessage(error)})
    }finally{
      running.current=null
      if(!control.signal.aborted){working('');refresh()}
    }
  }
  async function checkProvider(signal:AbortSignal){
    resetCandidate()
    const value=origin(provider)
    if(services.some(p=>p.origin===value))throw Error('This provider is already configured. Use Sync providers to check for signed changes.')
    const scope=await info(value,signal)
    signal.throwIfAborted()
    const entry={origin:value,pin:fingerprint(scope.publicKeyJwk)}
    validateServices([entry])
    inspect(entry)
    return 'Provider key received. Verify the fingerprint before continuing.'
  }
  async function getSettings(entry:Service){
    if(!trusted||!canRead)throw Error('Verify the provider fingerprint first.')
    const status=await acquire(wallet,entry)
    resetCandidate()
    setProvider('')
    return status
  }
  async function update(next:Service[]){
    validateServices(next)
    const status=await configure(wallet,next)
    resetCandidate()
    setProvider('')
    return status
  }
  async function importRecords(){
    if(!admin||!held||reviewed!==reviewKey)throw Error('Review the current files first.')
    review('')
    return approveImport(wallet,held.digest)
  }
  async function readDirectory(signal:AbortSignal){
    show(undefined)
    const id=did.trim()
    const prior=stored(id)
    const answer=await resolve(origin(gateway),id,prior,signal,id===wallet.did?policy.head:undefined)
      .catch((error:unknown)=>{
        if(error&&typeof error==='object'&&'status' in error&&error.status===404)
          throw Error('This gateway could not find a current signed record. Try another gateway or ask the controller to republish.')
        throw error
      })
    signal.throwIfAborted()
    remember(answer.publication)
    changed(v=>v+1);pinned(!!prior);show(answer)
    return 'Verified the controller signature and signed DID history.'
  }
  async function publishDirectory(signal:AbortSignal){
    const to=origin(gateway)
    if(!canPublish||!wallet.controller||!approved||(!targets.length&&!withdraw))
      throw Error('Review the exact storage endpoints before publishing.')
    await wallet.confirm(withdraw?'Withdraw published storage endpoints':'Publish storage endpoints')
    signal.throwIfAborted()
    if(wallet.locked||verifyAuthority(wallet.authority).digest!==digest)
      throw Error('The wallet changed. Review the provider list again.')
    const latest=stored(wallet.did)
    if(latest?.descriptor.signature!==known?.descriptor.signature)
      throw Error('The last public version changed. Resolve your DID and review it again.')
    // Persist the controller's signed choice before delivery. A lost response
    // or reload must never produce two different signatures at one version.
    const item:Publication=reuse&&latest?latest:
      publication(wallet.authority.bundle,wallet.controller,targets,latest)
    remember(item)
    changed(v=>v+1);consentTo('');setWithdraw(undefined);setRenew(false);show(undefined)
    try{await publish(to,item,signal)}
    catch(error){
      throw Error(errorMessage(error)+' Delivery is unconfirmed. Retry the saved version before signing another update.')
    }
    return withdraw?'Published an empty list of endpoints. Earlier copies can still exist.':
      'The directory accepted the signed endpoints. Check availability through an independent gateway.'
  }

  return <div className="stack zw-providers">
    <div className="page-head">
      <div><div className="eyebrow">Network</div><h1>Storage providers</h1></div>
      <button className="btn" disabled={!!busy||!canRead||(!services.length&&!hadProviders)}
        onClick={()=>run('storage','sync',()=>sync(wallet))}>
        <RefreshCw size={16}/>{busy==='sync'?'Syncing…':'Sync providers'}
      </button>
    </div>
    <section className="card stack" aria-label="Wallet storage">
      <div className="page-head">
        <div className="row"><HardDrive size={20}/><h2>This device</h2></div>
        <span className="badge">{services.length===0?'Local only':services.length===1?'1 provider':services.length+' providers'}</span>
      </div>
      <p>{services.length?'Each provider stores encrypted copies. Sync to check receipts and retrieve files from your other devices.':
        'Your files stay on this device. Add a decentralized web node (DWN) to keep an encrypted copy and share it with your linked devices.'}</p>
      {hadProviders&&<p className="muted">Sync providers to retry any pending removal notices.</p>}
      {services.map(entry=><article key={entry.pin} className="zw-node">
        <div className="page-head">
          <h3><Cloud size={17}/> {entry.origin}</h3>
          {admin&&removing!==entry.pin&&<button className="btn small" disabled={!!busy}
            aria-label={'Remove '+entry.origin} onClick={()=>{resetCandidate();remove(entry.pin)}}>Remove</button>}
        </div>
        <div><span className="zw-pin"><ShieldCheck size={14}/> Pinned signing key</span><code>{entry.pin}</code></div>
        {admin&&removing!==entry.pin&&<ProviderLease wallet={wallet} service={entry} disabled={!!busy}/>}
        {removing===entry.pin&&<div className="zw-warning">
          <p>Remove {entry.origin} from your storage providers? {services.length===1?
            'This leaves your wallet without a remote copy. Keep a verified backup first.':
            'Sync a replacement before removing the old provider.'} This cannot erase copies the provider already holds.</p>
          <div className="row">
            <button className="btn danger" disabled={!!busy} onClick={()=>run('storage','remove',()=>update(services.filter(s=>s.pin!==entry.pin)))}>
              {busy==='remove'?'Checking copies…':'Confirm removal'}</button>
            <button className="btn" disabled={!!busy} onClick={()=>remove('')}>Cancel</button>
          </div>
        </div>}
      </article>)}
      {message('storage')}
      {held&&<section className="zw-warning" aria-label="Historical import review">
        <h3>Files held for review</h3>
        <p>Your wallet can verify these files against the provider receipts, but cannot confirm the original writer’s authority. These files have not been imported.</p>
        {!admin?<p>Ask an administrator to sync and review these files on their device.</p>:<>
          <p>Check each file’s name, size and SHA-256 hash against a trusted copy. Importing will add the files to this wallet and replicate them to your current providers.</p>
          <strong>Source providers</strong>
          {held.providers.map(address=><code key={address}>{address}</code>)}
          <strong>Files ({held.files.length})</strong>
          <ul className="zw-hold" aria-label="Files awaiting approval" tabIndex={0}>
            {held.files.map((file,i)=><li key={i}>
              <code dir="ltr">{reviewedName(file.name)}</code><span>{file.size} bytes</span>
              <code>{file.sha256}</code>
            </li>)}
          </ul>
          <div>Digest of this selection and its receipts<code>{held.digest}</code></div>
          <label><input type="checkbox" checked={reviewed===reviewKey} disabled={!!busy}
            onChange={e=>review(e.target.checked?reviewKey:'')}/>I independently verified these files</label>
          <div><button className="btn" disabled={!!busy||reviewed!==reviewKey}
            onClick={()=>run('storage','import',importRecords)}>{busy==='import'?'Importing…':'Approve import'}</button></div>
        </>}
      </section>}
      {!admin&&<p className="muted">Only an authorized administrator can change providers.</p>}
      {admin&&services.length>=8&&<p className="muted">You have reached the limit of eight providers.</p>}
      {canRead&&
        <form className="zw-fields" onSubmit={e=>{e.preventDefault();void run('storage','inspect',checkProvider)}}>
          <h3>Connect a provider</h3>
          <p>Only one administrator should add the first provider. On other devices, check that provider and choose Get existing settings to sync the signed changes.</p>
          <label htmlFor="zw-provider">Provider origin</label>
          <div className="zw-controls">
            <input id="zw-provider" type="url" required autoComplete="off" spellCheck={false} disabled={!!busy}
              placeholder="https://node.example.org" value={provider} onChange={e=>{setProvider(e.target.value);resetCandidate()}}/>
            <button className="btn" disabled={!!busy||!provider.trim()}><KeyRound size={16}/>{busy==='inspect'?'Checking…':'Check provider'}</button>
          </div>
          <p className="muted">Enter an HTTPS address with no path. A localhost address works only on this computer.</p>
        </form>}
      {canRead&&candidate&&<div className="zw-review">
        <h3>{candidate.origin}</h3>
        <code>{candidate.pin}</code>
        <p>Compare this fingerprint with the operator’s copy or another linked device through a trusted channel.</p>
        <p>This provider receives your DID, device proof and signed history before it replies. That includes past and current device public keys and private provider addresses.</p>
        <p>Get existing settings checks for a signed update before syncing encrypted data.{canAdd&&' Add provider signs a change to your settings and sends encrypted copies.'}</p>
        <label><input type="checkbox" disabled={!!busy} checked={trusted} onChange={e=>trust(e.target.checked)}/>I verified this fingerprint</label>
        <div className="row">
          <button className="btn" disabled={!!busy||!trusted} onClick={()=>run('storage','acquire',()=>getSettings(candidate))}>
            <RefreshCw size={16}/>{busy==='acquire'?'Getting settings…':'Get existing settings'}</button>
          {canAdd&&<button className="btn primary" disabled={!!busy||!trusted} onClick={()=>run('storage','add',()=>update([...services,candidate]))}>
            <Plus size={16}/>{busy==='add'?'Adding…':'Add provider'}</button>}
          <button className="btn" disabled={!!busy} onClick={resetCandidate}>Cancel</button>
        </div>
      </div>}
    </section>

    <section className="card stack" aria-label="Public discovery">
      <div className="row"><Globe size={20}/><h2>Public discovery</h2></div>
      <p>Linked devices can find private providers through pairing. Public discovery lets anyone look up a DID and verify its published endpoints.</p>
      <div className="zw-fields">
        <label htmlFor="zw-gateway">Directory gateway</label>
        <input id="zw-gateway" type="url" required autoComplete="off" spellCheck={false} disabled={!!busy}
          value={gateway} placeholder="https://gateway.example.org"
          onChange={e=>{setGateway(e.target.value);consentTo('');show(undefined);say(undefined)}}/>
        <p className="muted">Choose a node connected to the discovery network. It can see which DID you look up. The signed result is saved on this device to detect conflicting or older records.</p>
      </div>
      <form className="zw-fields" onSubmit={e=>{e.preventDefault();void run('directory','lookup',readDirectory)}}>
        <div className="page-head">
          <label htmlFor="zw-resolve">DID to resolve</label>
          <button type="button" className="btn small" disabled={!!busy} onClick={()=>{lookup(wallet.did);show(undefined);say(undefined)}}>Use my DID</button>
        </div>
        <div className="zw-controls">
          <input id="zw-resolve" required spellCheck={false} autoComplete="off" disabled={!!busy}
            placeholder="did:zweb:solo:I…" value={did} onChange={e=>{lookup(e.target.value);show(undefined);say(undefined)}}/>
          <button className="btn" disabled={!!busy||!did.trim()||!gateway.trim()}><Search size={16}/>{busy==='lookup'?'Resolving…':'Resolve DID'}</button>
        </div>
      </form>
      {message('directory')}
      {result&&result.expires<=Date.now()&&<p className="zw-warning">This result has expired. Resolve again for current endpoints.</p>}
      {result&&result.expires>Date.now()&&<div className="zw-review">
        <h3><CheckCircle2 size={17}/> Verified DID document</h3>
        <strong>Version {result.version} · Expires {new Date(result.expires).toLocaleString()}</strong>
        <p>{priorLookup?'This history includes the previously saved checkpoint.':'First lookup on this device. Compare the head with the controller independently.'} Other nodes may know a newer version.</p>
        <strong>Identity head</strong><code>{result.head}</code>
        <strong>Service record digest</strong><code>{result.digest}</code>
        {result.services.map(service=><div key={service.pin}><strong>{service.origin}</strong><code>{service.pin}</code></div>)}
        {!result.services.length&&<p>This version lists no endpoints.</p>}
        <pre tabIndex={0} aria-label="Resolved DID document">{JSON.stringify(result.document,null,2)}</pre>
      </div>}
      <div className="zw-node">
        <h3>Publish my storage endpoints</h3>
        {cacheError?<p role="alert">{cacheError}</p>:record?<div>
          <p>Last signed record on this device · Version {record.version} · {record.expires>Date.now()?'Expires':'Expired'} {new Date(record.expires).toLocaleString()}</p>
          <p className="muted">Resolve your DID through a different gateway to check availability.</p>
          {record.services.map(s=><p key={s.pin}>{s.origin}</p>)}
          {!record.services.length&&<p>This record withdraws all endpoints.</p>}
          {!compatible?<p className="zw-warning">The signed record contains a newer or conflicting controller history. Sync your settings and verify the DID history before publishing.</p>:
            !isCurrent&&<p className="zw-warning">The signed record no longer matches the current wallet. Publish an update or withdraw the endpoints.</p>}
        </div>:<p className="muted">No publication saved on this device. If you published elsewhere, resolve your DID first.</p>}
        {!wallet.controller||!admin?<p>Use the administrator device holding the controller key to publish.</p>:canPublish&&(services.length||record)?
          <>
            {record&&<label><input type="checkbox" checked={withdraw} disabled={!!busy||!services.length}
              onChange={e=>{setWithdraw(e.target.checked);consentTo('');setRenew(false)}}/>Withdraw all published endpoints</label>}
            <p>{withdraw?'Publish an empty list. Other people may retain earlier copies.':
              'Publishing links your DID, public key history, provider addresses and key fingerprints. Others can copy these details permanently. Your files remain encrypted.'}</p>
            <code>{wallet.did}</code>
            {!withdraw&&<strong>Choose which providers to publish</strong>}
            {!withdraw&&services.map(s=><div key={s.pin}>
              <label><input type="checkbox" disabled={!!busy} checked={published(targets,s)}
                onChange={e=>toggleEndpoint(s.pin,e.target.checked)}/>Include {s.origin}</label>
              <code>{s.pin}</code>
            </div>)}
            {!withdraw&&targets.some(s=>new URL(s.origin).hostname==='localhost')&&<p className="zw-warning">A localhost endpoint only works on the computer running that node.</p>}
            {same&&<label><input type="checkbox" disabled={!!busy} checked={renew}
              onChange={e=>{setRenew(e.target.checked);consentTo('')}}/>Sign a new version to renew for seven days</label>}
            <p className="muted">{reuse?'Resend the saved version without extending its expiry.':'This version will expire in seven days.'}</p>
            <label><input type="checkbox" disabled={!!busy||(!withdraw&&!targets.length)} checked={approved}
              onChange={e=>consentTo(e.target.checked?approval:'')}/>{withdraw?'I understand this withdrawal will be public':'I understand these endpoints will be public'}</label>
            <div><button className="btn" disabled={!!busy||!approved||!gateway.trim()} onClick={()=>run('directory','publish',publishDirectory)}>
              <Globe size={16}/>{busy==='publish'?'Publishing…':withdraw?'Publish withdrawal':'Publish storage endpoints'}
            </button></div>
          </>:!cacheError&&compatible&&<p className="muted"><LockKeyhole size={14}/> Add a provider to choose whether to publish it.</p>}
      </div>
    </section>
  </div>
}
