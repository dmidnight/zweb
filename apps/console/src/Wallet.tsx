import {EnrollKit,RestoreKit} from './WalletRecovery'
import {LinkSource,LinkTarget} from './DeviceLink'
import {WitnessedSecurity} from './WitnessedSecurity'
import type {WitnessedBinding} from './witnessed'
import {useEffect,useState} from 'react'
import {localSignerFingerprints,signerIds} from './device-keys'
import {ArrowRight, Fingerprint, KeyRound, LockKeyhole, LogOut, MonitorSmartphone, Plus, ShieldCheck} from 'lucide-react'
import './wallet.css'

function useAction(){
  const [busy, pending] = useState('')
  const [error, report] = useState('')
  async function run(action:string, execute:()=>Promise<unknown>){
    if(busy) return
    report('')
    pending(action)
    try { await execute() }
    catch(e){
      if(!(e instanceof Error)){report('Could not complete the request. Try again.');return}
      const cancelled=['AbortError','NotAllowedError'].includes(e.name)||/timed out|cancelled|not allowed/i.test(e.message)
      report(cancelled?'The passkey prompt closed without completing. Try again when ready.':e.message||'Could not complete the request. Try again.')
    } finally { pending('') }
  }
  return {run,busy,error}
}

function WalletArt(){
  return <svg viewBox="0 0 540 420" className="wl-art" aria-hidden="true">
    <defs>
      <linearGradient id="wl-cover" x1="0" y1="0" x2="0.9" y2="1">
        <stop stopColor="#2ab59a"/><stop offset=".48" stopColor="#098a78"/><stop offset="1" stopColor="#006257"/>
      </linearGradient>
      <linearGradient id="wl-lining" x1="0" y1="0" x2=".7" y2="1">
        <stop stopColor="#095850"/><stop offset="1" stopColor="#002a27"/>
      </linearGradient>
      <linearGradient id="wl-id" x1=".1" y1="0" x2=".5" y2="1">
        <stop stopColor="#fff"/><stop offset="1" stopColor="#d6ecea"/>
      </linearGradient>
      <filter id="wl-shadow" x="-50%" y="-80%" width="200%" height="260%">
        <feDropShadow dx="-3" dy="15" stdDeviation="16" floodColor="#005044" floodOpacity=".22"/>
      </filter>
      <filter id="wl-edge" x="-30%" y="-60%" width="160%" height="220%">
        <feDropShadow dx="0" dy="4" stdDeviation="4" floodColor="#002723" floodOpacity=".25"/>
      </filter>
      <pattern id="wl-texture" width="4" height="4" patternUnits="userSpaceOnUse">
        <circle cx="1" cy="1" r=".75" fill="#fff" opacity=".13"/>
      </pattern>
    </defs>
    <g fill="none" stroke="#549e91" opacity=".36">
      <circle cx="270" cy="204" r="177" strokeDasharray="3 8"/>
      <circle cx="270" cy="204" r="204" opacity=".55"/>
      <circle cx="270" cy="204" r="234" strokeDasharray="1 7"/>
    </g>
    <g fill="#0b8675" stroke="#effffa" strokeWidth="4">
      <circle cx="103" cy="87" r="7"/><circle cx="430" cy="331" r="7"/>
      <circle cx="95" cy="232" r="5"/><circle cx="441" cy="158" r="5"/>
    </g>
    <g transform="rotate(-8 270 220)" filter="url(#wl-shadow)">
      <rect x="112" y="118" width="302" height="220" rx="27" fill="#075951"/>
      <rect x="118" y="124" width="290" height="205" rx="21" fill="url(#wl-lining)"/>
      <g transform="rotate(-12 235 172)" filter="url(#wl-edge)">
        <rect x="148" y="61" width="233" height="157" rx="17" fill="#207a6c"/>
        <rect x="148" y="58" width="233" height="157" rx="17" fill="#70ddbe" stroke="#adf7de"/>
        {Array.from({length:13},(_,i)=><path key={i} d={'M'+(188+i*11)+' 58l-70 91'} stroke="#45c4a7" fill="none"/>)}
      </g>
      <g transform="rotate(14 269 180)" filter="url(#wl-edge)">
        <rect x="163" y="94" width="246" height="159" rx="17" fill="url(#wl-id)" stroke="#fff"/>
        <circle cx="207" cy="136" r="25" fill="#c6e8e1"/>
        <circle cx="207" cy="130" r="8" fill="#238d7c"/>
        <path d="M192 151a15 13 0 0 1 30 0q-15 14-30 0" fill="#238d7c"/>
        <rect x="248" y="123" width="92" height="8" rx="4" fill="#519189"/>
        <rect x="248" y="141" width="62" height="6" rx="3" fill="#a0c6c0"/>
        <ShieldCheck x="361" y="120" width="28" height="28" stroke="#0d8974"/>
      </g>
      <path d="M112 143q1 27 30 27h253q24 0 24 24v126q0 24-24 24H139q-27 0-27-27Z" fill="#004e47"/>
      <path d="M112 140q1 26 30 26h253q24 0 24 24v124q0 24-24 24H139q-27 0-27-27Z" fill="url(#wl-cover)" stroke="#70e1be" strokeWidth="1.5"/>
      <rect x="114" y="168" width="303" height="167" rx="20" fill="url(#wl-texture)"/>
      <rect x="123" y="177" width="285" height="150" rx="15" stroke="#afffe7" strokeOpacity=".55" strokeDasharray="4 5" fill="none"/>
      <path transform="translate(149 206) scale(1.5)" fill="#b0ffe8" d="M0 6h7l6 19H6zM10 6h7l6 19h-7ZM21 6h9l-5 15Z"/>
      <g filter="url(#wl-edge)">
        <path d="M425 222h-56a32 32 0 0 0 0 64h56q6 0 6-7v-50q0-7-6-7Z" fill="url(#wl-lining)" stroke="#56bdab"/>
        <circle cx="370" cy="254" r="15" fill="#ade5d9" stroke="#fff"/>
        <circle cx="370" cy="254" r="10" fill="#80c7b9"/>
      </g>
    </g>
    <g filter="url(#wl-edge)" transform="translate(365 291)">
      <circle r="50" fill="url(#wl-id)" stroke="#fff" strokeWidth="3"/>
      <Fingerprint x="-29" y="-29" width="58" height="58" stroke="#087768" strokeWidth="1.5"/>
    </g>
  </svg>
}

export default function Welcome({enroll,login,signedIn}:{enroll:(name:string,attachment:AuthenticatorAttachment)=>Promise<void>,login:()=>Promise<void>,signedIn:()=>Promise<void>}){
  const [name,setName]=useState('')
  const [external,chooseExternal]=useState(false)
  const [restoring,toggle]=useState(false)
  const [linking,link]=useState(false)
  const [profile,setProfile]=useState<'checking'|'empty'|'local'|'unavailable'>('checking')
  const {run,busy,error}=useAction()
  const supported=window.isSecureContext && !!window.PublicKeyCredential
  useEffect(()=>{
    if(restoring||linking||!supported)return
    let stale=false
    signerIds().then(ids=>{
      if(!stale)setProfile(ids.size?'local':'empty')
    },()=>{if(!stale)setProfile('unavailable')})
    return ()=>{stale=true}
  },[restoring,linking,supported])
  const ready=supported&&(profile==='empty'||profile==='local')
  const local=profile==='local'
  const access=<>
    <button type="button" className="btn" disabled={!!busy||!ready} onClick={()=>link(true)}><MonitorSmartphone size={19}/>Link this device</button>
    <button type="button" className="wl-recover" disabled={!!busy||!ready} onClick={()=>toggle(true)}>Recover with account kit</button>
  </>
  return <main className="wl-welcome">
    <section>
      <div className="page-head">
        <div className="wl-logo"><img src="/mark.svg" width="35" height="35" alt=""/> {process.env.ZWEB_BRAND}</div>
        <a href="/">Back to wallet</a>
      </div>
      {linking?<LinkTarget cancel={()=>link(false)} signedIn={signedIn}/>:restoring?<RestoreKit cancel={()=>toggle(false)}/>:<form onSubmit={e=>{e.preventDefault();if(ready&&name.trim())run('create',()=>enroll(name.trim(),external?'cross-platform':'platform'))}}>
        <h1>{local?'Open your workspace':'Hosted workspace'}</h1>
        <p>This optional account works only at <b>{location.host}</b>. Your local wallet and DID work independently. {local?'Choose a passkey you enrolled here.':'To join, create a separate passkey. On a Mac, use Touch ID or your screen lock.'}</p>
        {!supported&&<div className="wl-error" role="alert">Passkeys require a compatible browser on HTTPS or localhost.</div>}
        {profile==='unavailable'&&<div className="wl-error" role="alert">Allow persistent site storage and reload to use this workspace.</div>}
        {error&&<div className="wl-error" role="alert">{error}</div>}
        {local&&<>
          <button className="btn primary" type="button" disabled={!!busy} onClick={()=>run('login',login)}><Fingerprint size={21}/>{busy==='login'?'Waiting for your passkey…':'Sign in with passkey'}</button>
          {access}
          <div className="wl-line">Or create a separate account</div>
        </>}
        <label htmlFor="wl-name">Display name</label>
        <input id="wl-name" placeholder="Your name" value={name} autoComplete="name" maxLength={80} required onChange={e=>setName(e.target.value)}/>
        <label className="wl-external"><input type="checkbox" checked={external} disabled={!!busy} onChange={event=>chooseExternal(event.target.checked)}/>Use a phone or security key instead</label>
        <button className={local?'btn':'btn primary'} disabled={!ready||!name.trim()||!!busy}>{busy==='create'?'Confirm on your device':'Create workspace account'}<ArrowRight size={18}/></button>
        {!local&&<>
          <div className="wl-line">Already have an account here?</div>
          {profile==='empty'&&<p>Link this browser or app from a device signed in to this workspace. You’ll find the code under <b>Passkeys</b>.</p>}
          {access}
        </>}
        <div className="wl-info"><LockKeyhole size={16}/><span>Your signing and file keys stay on your enrolled devices. The service can read hosted credentials.</span></div>
      </form>}
    </section>
    <aside>
      <WalletArt/>
      <div><h2>One workspace, many roles</h2><p>Keep your credentials together as you join teams, change roles or start an organization.</p></div>
    </aside>
  </main>
}

type Device={fingerprint:string,bindingFingerprint:string,deviceFingerprint:string,createdAt?:string,deviceType:string,backedUp:boolean,transports?:string[]}
function passkeyDetails(device:Device){
  const sync=device.backedUp?'Passkey backed up by provider':device.deviceType==='multiDevice'?'Passkey supports sync':'Device-bound passkey'
  const transports=(device.transports??[]).map(t=>t==='internal'?'Built-in authenticator':t==='hybrid'?'Nearby device':t.toUpperCase())
  return [sync,...transports].join(' · ')
}
type SecurityProps={
  user:{id:string,name:string,createdAt:string,passkeys:number,devices:Device[],witnessed?:WitnessedBinding}
  addPasskey:()=>Promise<void>
  removePasskey:(fingerprint:string)=>Promise<void>
  logout:()=>Promise<void>
  refresh:()=>Promise<void>
}
export function Security({user,addPasskey,removePasskey,logout,refresh}:SecurityProps){
  const {run,busy,error}=useAction()
  const [success,setSuccess]=useState(false)
  const [removing,setRemoving]=useState('')
  const [linkAttempt,reset]=useState(0)
  const [signers,identify]=useState<Set<string>|null>()
  useEffect(()=>{
    let stale=false
    localSignerFingerprints().then(keys=>{if(!stale)identify(keys)},()=>{if(!stale)identify(null)})
    return ()=>{stale=true}
  },[user.devices])
  const local=(device:Device)=>signers?.has(device.deviceFingerprint)===true
  const enrolled=user.devices.filter(local)
  const date=(value:string)=>new Date(value).toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'})
  return <div className="stack wl-security">
    <div className="page-head"><h1>Workspace security</h1>
      <button className="btn" disabled={!!busy} onClick={()=>run('logout',logout)}><LogOut size={16}/>Sign out</button>
    </div>
    <section className="card stack">
      <h2>{user.name}</h2>
      <div><div className="eyebrow">Workspace account ID</div><code>{user.id}</code></div>
      <p className="muted">Created {date(user.createdAt)} at {location.origin}</p>
      <p>These passkeys and recovery settings apply only to this service. Manage your DID and its devices in your <a href="/">local wallet</a>.</p>
    </section>
    <LinkSource key={linkAttempt} wallet={user.id} disabled={!!busy||user.passkeys>=10} refresh={refresh} reset={()=>reset(i=>i+1)}/>
    <section className="card stack">
      <div className="page-head"><h2>Passkeys ({user.passkeys})</h2>
        <button className="btn" disabled={!!busy||user.passkeys>=10} onClick={()=>run('add',async()=>{setRemoving('');setSuccess(false);await addPasskey();setSuccess(true)})}><Plus size={16}/>{busy==='add'?'Confirm on your device':'Add passkey'}</button>
      </div>
      <p>{user.passkeys>=10?'Remove a passkey before setting up another device.':'Add a passkey to sign in another way on this device. A synced passkey alone can’t open this workspace in a different browser or app.'}</p>
      {busy==='add'&&<p role="status">First verify an existing passkey. Then follow the prompt to create another one.</p>}
      {error?<div className="wl-error" role="alert">{error}</div>:success&&<p role="status">Passkey added.</p>}
      {signers!==undefined&&!enrolled.length&&<p role="alert">Couldn’t identify a local signing key. Check site storage or use another enrolled device.</p>}
      {(user.devices??[]).map((d,i)=><div className="wl-device" key={d.fingerprint}>
        <KeyRound size={20} aria-hidden="true"/><div>
        <div className="wl-title"><b>Passkey {i+1}</b>
          {enrolled.length>0&&<span className={'badge'+(local(d)?' wl-current':'')}>{local(d)?'This browser or app':'Another browser or app'}</span>}
        </div>
        {d.createdAt&&<p>Added {new Date(d.createdAt).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})}</p>}
        <p className="muted">{passkeyDetails(d)}</p>
        <details><summary>Key fingerprints</summary>
          <p>Enrollment</p><code>{d.bindingFingerprint}</code>
          <p>ML-DSA-65 device key</p><code>{d.deviceFingerprint}</code>
          <p>Passkey</p><code>{d.fingerprint}</code>
        </details>
        {user.passkeys>1 && (local(d)&&enrolled.length===1?
          <p className="muted">To remove this passkey, sign in on another linked device or add a second passkey here.</p>:removing===d.fingerprint?
          <div className="wl-confirm">
            <p>Remove passkey {i+1} from this account? Confirm with a different passkey. This signs you out of this workspace on every device. The device keeps its local file key, any downloaded files and the saved passkey.</p>
            <div className="row">
              <button className="btn danger" disabled={!!busy} onClick={()=>run('remove',()=>removePasskey(d.fingerprint))}>{busy==='remove'?'Waiting for verification…':'Remove and sign out'}</button>
              <button className="btn" disabled={!!busy} onClick={()=>setRemoving('')}>Cancel</button>
            </div>
          </div>:
          <div><button className="btn small danger" disabled={!!busy||!enrolled.length} onClick={()=>{setSuccess(false);setRemoving(d.fingerprint)}}>Remove passkey {i+1}</button></div>)}
        </div>
      </div>)}
    </section>
    <WitnessedSecurity key={user.id+user.witnessed?.head} wallet={user.id} current={user.witnessed}/>
    <EnrollKit key={user.id} wallet={user.id}/>
  </div>
}
