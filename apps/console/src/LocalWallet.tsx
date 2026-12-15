// This client starts in local storage. Hosted workspace sessions have a
// separate entry point and are never consulted to identify a local wallet.
import {useCallback,useEffect,useMemo,useRef,useState} from 'react'
import {ArrowUpRight,Check,ChevronRight,Copy,Download,Fingerprint,HardDrive,IdCard,LockKeyhole,MonitorSmartphone,Network,QrCode,ShieldCheck,WifiOff} from 'lucide-react'
import {verifyAuthority} from '../../../packages/wallet/authority'
import {stored,verifyPublication} from '../../../packages/wallet/directory'
import {createWallet,profiles,unlockWallet,type Wallet} from './local-vault'
import {replicaStatus,watchReplicas} from './replicas'
import DevicePanel,{LinkDevice} from './DevicePanel'
import WalletControl,{RestoreWallet} from './WalletControl'
import Providers from './Providers'
import Storage from './Storage'
import {errorMessage} from './errors'
import './local-wallet.css'

const brand=process.env.ZWEB_BRAND
const links=[
  ['identity','DID & keys','DID & keys',IdCard],
  ['security','Devices','Devices',MonitorSmartphone],
  ['storage','Private storage','Storage',HardDrive],
  ['network','Storage providers','Providers',Network]
] as const
const current=()=>links.find(([id])=>location.hash==='#/'+id)??links[0]

function Logo(){
  return <div className="lw-logo"><img src="/mark.svg" width="32" height="32" alt=""/>{brand}</div>
}
function Workspace(){
  return <a className="lw-workspace" href="/workspace/">Hosted workspace <ArrowUpRight size={15}/></a>
}

// Open rings, connected devices and an identity card stay visible at any
// resolution without a network fetch or third-party image.
function IdentityArt(){
  return <svg className="lw-art" viewBox="0 0 480 344" fill="none" aria-hidden="true">
    <defs>
      <linearGradient id="lw-green" x1=".12" y1="0" x2=".9" y2="1">
        <stop stopColor="#169985"/><stop offset="1" stopColor="#044640"/>
      </linearGradient>
      <linearGradient id="lw-paper" x1=".35" y1=".1" x2=".75" y2=".95">
        <stop stopColor="#fff"/><stop offset="1" stopColor="#dbfff1"/>
      </linearGradient>
      <filter id="lw-shadow" x="-50%" y="-50%" width="200%" height="210%">
        <feDropShadow dx="0" dy="16" stdDeviation="12" floodColor="#095449" floodOpacity=".2"/>
      </filter>
    </defs>
    <g stroke="#12857a" strokeOpacity=".35">
      <circle cx="240" cy="172" r="150" strokeDasharray="3 5"/>
      <circle cx="240" cy="172" r="117"/>
      <ellipse cx="240" cy="172" rx="216" ry="99" transform="rotate(-19 240 172)"/>
      <ellipse cx="240" cy="172" rx="212" ry="96" transform="rotate(21 240 172)" strokeDasharray="4 5"/>
    </g>
    {[[78,292],[124,77],[376,235],[443,107],[36,177]].map(([x,y])=>
      <circle key={x} cx={x} cy={y} r={x===124||x===376?8:5} fill="#108474" stroke="#effff9" strokeWidth="3"/>)}
    <g filter="url(#lw-shadow)">
      <g transform="rotate(13 240 172)">
        <rect x="113" y="75" width="254" height="178" rx="18" fill="#6fcab8" stroke="#4bb6a2"/>
        <rect x="124" y="86" width="232" height="156" rx="12" fill="#b5f1e0"/>
      </g>
      <g transform="rotate(-9 240 172)">
        <rect x="108" y="91" width="264" height="168" rx="18" fill="url(#lw-green)"/>
        <rect x="108" y="86" width="264" height="168" rx="18" fill="url(#lw-paper)" stroke="#f9fffc"/>
        <rect x="126" y="105" width="62" height="62" rx="14" fill="url(#lw-green)"/>
        <g transform="translate(141 120)" fill="#a2f4dc">
          <path d="M3 4h24l-5 6H1zM10 22h21l-2 6H5z"/>
          <path fill="#f2fff9" d="M20 5h8L12 27H4z"/>
        </g>
        <path d="M208 124h86M208 145h120M132 204h136M132 221h79" stroke="#147769" strokeOpacity=".46" strokeWidth="7" strokeLinecap="round"/>
        <Fingerprint x={297} y={184} size={51} color="#0b8170" strokeWidth={1.25}/>
      </g>
    </g>
    <g transform="translate(309 207)" filter="url(#lw-shadow)">
      <circle cx="40" cy="40" r="38" fill="#076055" stroke="#ecfff9" strokeWidth="5"/>
      <ShieldCheck x={20} y={20} size={40} strokeWidth={1.7} color="#b9fbe6"/>
    </g>
  </svg>
}

type Profile=Awaited<ReturnType<typeof profiles>>[number]
function Connect({opened}:{opened:(wallet:Wallet)=>void}){
  const [list,setList]=useState<Profile[]>()
  const [profile,choose]=useState('')
  const [mode,show]=useState<'unlock'|'create'|'link'|'restore'>('unlock')
  const [name,edit]=useState('')
  const [busy,wait]=useState(false)
  const [error,report]=useState('')
  const supported=window.isSecureContext && !!window.PublicKeyCredential && 'indexedDB' in window
  useEffect(()=>{
    if(!supported)return
    let stale=false
    profiles().then(items=>{
      if(!stale){choose(items[0]?.did??'');setList(items)}
    },e=>{if(!stale)report(errorMessage(e))})
    return ()=>{stale=true}
  },[supported])
  const existing=!!list?.length
  const creating=!existing || mode==='create'
  const back=()=>{report('');show('unlock')}
  async function enter(){
    if(!list||busy||!supported)return
    wait(true)
    report('')
    try{
      opened(creating?await createWallet(name.trim()):await unlockWallet(profile))
    }catch(e){
      report(e instanceof Error && ['AbortError','NotAllowedError'].includes(e.name)
        ?'The passkey prompt closed. Try again on this device.':errorMessage(e))
      wait(false)
    }
  }
  if(mode==='link'||mode==='restore')return <main className="lw-pair">
    <Logo/>
    <section className="card">
      {mode==='link'?<LinkDevice cancel={back} opened={opened}/>:<RestoreWallet cancel={back} opened={opened}/>}
    </section>
  </main>
  const fresh=!existing && !!list
  return <main className="lw-entry">
    <section>
      <Logo/>
      <form onSubmit={event=>{event.preventDefault();void enter()}}>
        {!creating&&<div className="lw-lock"><LockKeyhole size={15}/>Wallet locked</div>}
        <h1>{creating?'Create your wallet':'Unlock your wallet'}</h1>
        <p className="lw-intro">{creating?'Create a private identity on this device with a passkey. You can add other devices later.':'Use the passkey you set up in this browser or app.'}</p>
        {!supported?<div className="lw-error" role="alert">Use a browser that supports passkeys and private storage on HTTPS or localhost.</div>
          :!list&&!error?<p role="status">Checking this device…</p>:null}
        {error&&<div className="lw-error" role="alert">{error}</div>}
        {list&&<>
          {creating?<div className="lw-field">
            <label htmlFor="lw-name">Display name</label>
            <input id="lw-name" autoComplete="off" placeholder="Your name" value={name} maxLength={80} disabled={busy} required onChange={e=>edit(e.target.value)}/>
          </div>:<div className="lw-field">
            {list.length>1?<><label htmlFor="lw-profile">Wallet</label>
              <select id="lw-profile" value={profile} disabled={busy} onChange={e=>choose(e.target.value)}>
                {list.map(p=><option key={p.did} value={p.did}>{p.name} · {p.did.slice(-10)}</option>)}
              </select></>:<strong>{list[0].name}</strong>}
            <code>{profile}</code>
          </div>}
          <button className="btn primary" disabled={busy||(creating?!name.trim():!profile)}>
            <Fingerprint size={20}/>{busy?'Confirm with your passkey':creating?'Create wallet':'Unlock wallet'}
          </button>
          {busy&&creating&&<p className="lw-prompt" role="status">Your device may ask twice to create and verify the passkey.</p>}
          {fresh&&<div className="lw-rule">Already have a wallet?</div>}
          <button type="button" className="btn" disabled={busy} onClick={()=>{report('');show('link')}}><QrCode size={19}/>Link this device</button>
          <div className="lw-extras">
            {existing&&<button type="button" disabled={busy} onClick={()=>{report('');show(creating?'unlock':'create')}}>
              {creating?'Back to unlock':'Create another wallet'}
            </button>}
            <button type="button" disabled={busy} onClick={()=>{report('');show('restore')}}>Restore wallet</button>
          </div>
        </>}
      </form>
      <footer>Using a hosted account? <Workspace/></footer>
    </section>
    <aside>
      <IdentityArt/>
      <div>
        <h2>Keep a second way in</h2>
        <p>Link another trusted device for everyday access. Back up your controller keys and files separately. A synced passkey alone can’t restore them.</p>
      </div>
    </aside>
  </main>
}

function saveJSON(value:unknown,file:string){
  const a=document.createElement('a')
  const href=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+'\n'],{type:'application/json'}))
  a.href=href
  a.download=file
  a.click()
  setTimeout(()=>URL.revokeObjectURL(href),30000)
}

function inspect(wallet:Wallet){
  const authority=verifyAuthority(wallet.authority)
  const {policy}=authority
  if(policy.did!==wallet.did)throw Error('The wallet identifier does not match its authorization history.')
  // The provider list in the private policy is only for authorized readers.
  // Project the separately signed, fresh public descriptor, if one exists.
  let reason=''
  try{
    const publication=stored(wallet.did)
    if(publication){
      const visible=verifyPublication(publication,wallet.did,undefined,policy.head)
      if(visible.head!==policy.head)throw Error('Stale controller')
      if(visible.services.some(s=>!policy.services.some(p=>s.origin===p.origin && s.pin===p.pin)))
        reason='The public record still lists a provider you removed. Update or withdraw the record in Storage providers.'
      return {authority,doc:visible.document,until:visible.expires,reason}
    }
  }catch{
    reason='The last public record could not be verified for these keys. Review discovery in Storage providers.'
  }
  const {service:_,...doc}=authority.document
  return {authority,doc,until:0,reason}
}
function Identity({wallet,refresh}:{wallet:Wallet,refresh:()=>void}){
  const [copied,setCopied]=useState(false)
  const [message,notify]=useState('')
  const [tick,expire]=useState(0)
  const result=useMemo(()=>{
    try{return inspect(wallet)}catch(e){return {error:errorMessage(e)}}
  },[wallet,wallet.authority,tick])
  const until='until' in result?result.until:0
  useEffect(()=>{
    // Another tab can store or withdraw a verified public descriptor.
    const check=()=>expire(i=>i+1)
    window.addEventListener('storage',check)
    return ()=>window.removeEventListener('storage',check)
  },[])
  useEffect(()=>{
    if(!until)return
    const timer=setTimeout(()=>expire(i=>i+1),Math.max(1,Math.min(86400000,until-Date.now()+1)))
    return ()=>clearTimeout(timer)
  },[until,tick])
  if('error' in result)return <p role="alert" className="lw-error">{result.error} Lock the wallet and verify it on a trusted device.</p>
  const {authority:{policy,digest},doc,reason}=result
  const devices=policy.devices.length
  async function copy(){
    try{await navigator.clipboard.writeText(wallet.did);setCopied(true);notify('DID copied.')}
    catch{notify('Select and copy your DID from the card.')}
  }
  return <div className="stack lw-identity">
    <div className="page-head">
      <div>
        <div className="eyebrow">Personal wallet</div>
        <h1>DID &amp; keys</h1>
      </div>
      <div className="lw-verified"><ShieldCheck size={18}/>History verified locally</div>
    </div>
    <section className="lw-id-card">
      <div className="lw-id-name">
        <b>{wallet.name}</b>
        <span>did:zweb:solo</span>
      </div>
      <code aria-label="Wallet DID">{wallet.did}</code>
      <div className="row">
        <button type="button" className="btn small" onClick={copy}>{copied?<Check size={15}/>:<Copy size={15}/>}Copy DID</button>
        <span role="status">{message}</span>
      </div>
    </section>
    <div className="lw-shortcuts">
      <a className="card" href="#/security">
        <MonitorSmartphone size={22}/>
        <span><b><span aria-label="Authorized devices">{devices}</span> authorized {devices===1?'device':'devices'}</b>
        <small>{devices===1?'Set up another device':'Manage device access'}</small></span>
        <ChevronRight size={17}/>
      </a>
      <a className="card" href="#/network">
        <Network size={22}/>
        <span><b>{policy.services.length===0?'Stored on this device':policy.services.length+' storage '+(policy.services.length===1?'provider':'providers')}</b>
        <small>{policy.services.length===0?'Connect a storage provider':'Check copies and provider keys'}</small></span>
        <ChevronRight size={17}/>
      </a>
    </div>
    <section className="card lw-document">
      <div className="stack">
        <div className="page-head">
          <h2>Identity verification</h2>
          <b className="badge">ML-DSA-65</b>
        </div>
        <p>{until?'This device verified a signed public record. Check network availability in Storage providers.':'Anyone with your signed key history can verify this DID offline. To let others look it up by DID alone, publish a public record in Storage providers.'}</p>
        {reason&&<p role="alert">{reason}</p>}
        <div className="lw-head">
          <b>Key history head</b>
          <code aria-label="Key history head">{policy.head}</code>
        </div>
      </div>
      <details>
        <summary>DID document</summary>
        <pre tabIndex={0} aria-label="DID document JSON">{JSON.stringify(doc,null,2)}</pre>
        <button className="btn small" onClick={()=>saveJSON(doc,'did.json')}><Download size={15}/>Download document</button>
      </details>
      <details>
        <summary>How this device protects your keys</summary>
        <p>{wallet.usesPrf
          ?'Unlocking requires a local browser key and a secret derived from your passkey using WebAuthn PRF.'
          :'This passkey did not provide a separate encryption secret. A non-exportable browser key encrypts your wallet. The app checks your passkey before using it.'}</p>
        <p>Clearing site data can remove this device’s keys and local files. Link another device and verify your storage copies before clearing this profile.</p>
      </details>
      <details>
        <summary>Signed key history</summary>
        <div className="stack">
          <p>Share the public history only with people who need to verify your DID. It contains every public controller key used so far.</p>
          <div className="lw-head"><b>Device policy hash</b><code>{digest}</code></div>
          <div className="row">
            <button className="btn small" onClick={()=>saveJSON(wallet.authority.bundle,'zweb-history.json')}><Download size={15}/>Export public history</button>
          </div>
        </div>
      </details>
    </section>
    <WalletControl wallet={wallet} refresh={refresh}/>
  </div>
}

function Frame({wallet,lock}:{wallet:Wallet,lock:()=>void}){
  const [route,select]=useState(current)
  const [,render]=useState(0)
  const [online,connected]=useState(navigator.onLine)
  const content=useRef<HTMLElement>(null)
  const refresh=useCallback(()=>render(i=>i+1),[])
  useEffect(()=>watchReplicas(wallet,refresh),[wallet,refresh])
  useEffect(()=>{
    const go=()=>select(current())
    const network=()=>connected(navigator.onLine)
    const update=(e:Event)=>{if((e as CustomEvent).detail===wallet.did)refresh()}
    window.addEventListener('hashchange',go)
    window.addEventListener('online',network)
    window.addEventListener('offline',network)
    window.addEventListener('zweb-wallet-updated',update)
    return ()=>{
      window.removeEventListener('hashchange',go)
      window.removeEventListener('online',network)
      window.removeEventListener('offline',network)
      window.removeEventListener('zweb-wallet-updated',update)
    }
  },[wallet,refresh])
  const [id,title]=route
  const replicas=replicaStatus(wallet)
  useEffect(()=>{
    document.title=title+' · '+brand
    content.current?.focus({preventScroll:true})
    window.scrollTo(0,0)
  },[title])
  return <div className="lw-frame">
    <header>
      <div className="lw-top">
        <Logo/>
        <a className="lw-state" href="#/network" title={replicas.policyOnly?replicas.message+' File copies unchecked.':replicas.message||'Check storage providers'}>
          {!online?<span className="lw-offline"><WifiOff size={15}/>Offline</span>
            :replicas.pending?<span className="lw-offline">Sync pending</span>
            :replicas.total===0?'Local only'
            :!replicas.message?'Copies unchecked'
            :replicas.verified===replicas.total?<span className="lw-online"><Check size={15}/>{replicas.policyOnly?'Policy verified':'Last sync verified'}</span>
            :<span className="lw-offline">{replicas.total-replicas.verified} pending</span>}
        </a>
        <span className="lw-name">{wallet.name}</span>
        <button className="btn" onClick={lock} aria-label="Lock wallet"><LockKeyhole size={16}/>Lock wallet</button>
      </div>
      <nav aria-label="Wallet">
        {links.map(([path,label,short,Icon])=><a key={path} href={'#/'+path} aria-current={id===path?'page':undefined} aria-label={label}>
          <Icon size={18}/><span>{label}</span><small>{short}</small>
        </a>)}
      </nav>
    </header>
    <main ref={content} tabIndex={-1}>
      {id==='identity'?<Identity wallet={wallet} refresh={refresh}/>
        :id==='security'?<DevicePanel wallet={wallet} refresh={refresh}/>
        :id==='storage'?<Storage wallet={wallet} refresh={refresh}/>
        :<Providers wallet={wallet} refresh={refresh}/>}
    </main>
    <footer><Workspace/></footer>
  </div>
}

export default function LocalWallet(){
  const [wallet,setWallet]=useState<Wallet>()
  const active=useRef<Wallet|undefined>(undefined)
  const [attempt,restart]=useState(0)
  const generation=useRef(0)
  const lock=useCallback(()=>{
    const open=active.current
    active.current=undefined
    restart(++generation.current)
    open?.lock()
    setWallet(undefined)
    document.title=brand+' · Wallet'
  },[])
  useEffect(()=>{
    const onLocked=(e:Event)=>{
      if(active.current?.did===(e as CustomEvent).detail && active.current?.locked)lock()
    }
    const unload=()=>{lock()}
    window.addEventListener('pagehide',unload)
    window.addEventListener('zweb-wallet-locked',onLocked)
    return ()=>{
      window.removeEventListener('pagehide',unload)
      window.removeEventListener('zweb-wallet-locked',onLocked)
      active.current?.lock()
    }
  },[lock])
  function opened(next:Wallet){
    // A passkey prompt can outlive its page. A restored tab must stay locked.
    if(attempt!==generation.current || next.locked){next.lock();return}
    active.current=next
    setWallet(next)
    if(!location.hash)history.replaceState(null,'','#/identity')
  }
  return wallet?<Frame wallet={wallet} lock={lock}/>:<Connect key={attempt} opened={opened}/>
}
