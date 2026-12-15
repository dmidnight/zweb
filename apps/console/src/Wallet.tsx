import {EnrollKit,RestoreKit} from './WalletRecovery'
import {WitnessedSecurity} from './WitnessedSecurity'
import type {WitnessedBinding} from './witnessed'
import {useState} from 'react'
import {ArrowRight, Fingerprint, KeyRound, LockKeyhole, LogOut, Plus, ShieldCheck} from 'lucide-react'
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

export default function Welcome({enroll,login}:{enroll:(name:string)=>Promise<void>,login:()=>Promise<void>}){
  const [name,setName]=useState('')
  const [restoring,toggle]=useState(false)
  const {run,busy,error}=useAction()
  const supported=window.isSecureContext && !!window.PublicKeyCredential
  return <main className="wl-welcome">
    <section>
      <div className="wl-logo"><img src="/mark.svg" width="35" height="35" alt=""/> {process.env.ZWEB_BRAND}</div>
      {restoring?<RestoreKit cancel={()=>toggle(false)}/>:<form onSubmit={e=>{e.preventDefault();if(name.trim())run('create',()=>enroll(name.trim()))}}>
        <h1>Create your wallet</h1>
        <p>Use a passkey to sign in, collect credentials and approve work across organizations.</p>
        <label htmlFor="wl-name">Display name</label>
        <input id="wl-name" placeholder="Your name" value={name} autoComplete="name" maxLength={80} required onChange={e=>setName(e.target.value)}/>
        {!supported&&<div className="wl-error" role="alert">Passkeys require a compatible browser on HTTPS or localhost.</div>}
        {error&&<div className="wl-error" role="alert">{error}</div>}
        <button className="btn primary" disabled={!supported||!name.trim()||!!busy}>{busy==='create'?'Confirm on your device':'Create wallet'}<ArrowRight size={18}/></button>
        <div className="wl-line">Already have a wallet?</div>
        <button className="btn" type="button" disabled={!supported||!!busy} onClick={()=>run('login',login)}><Fingerprint size={21}/>{busy==='login'?'Waiting for your passkey…':'Sign in with passkey'}</button>
        <button type="button" className="btn" disabled={!!busy} onClick={()=>toggle(true)}>Recover with wallet kit</button>
        <div className="wl-info"><LockKeyhole size={16}/><span>Your passkey unlocks this wallet. This browser holds your ML-DSA signing key and file key. Save a recovery kit before changing browsers or clearing site data. The service can read hosted credentials.</span></div>
      </form>}
    </section>
    <aside>
      <WalletArt/>
      <div><h2>One wallet, many roles</h2><p>Keep your credentials together as you join teams, change roles or start an organization.</p></div>
    </aside>
  </main>
}

type Device={fingerprint:string,bindingFingerprint:string,deviceFingerprint:string,createdAt?:string,deviceType:string,backedUp:boolean,transports?:string[]}
type SecurityProps={
  user:{id:string,name:string,createdAt:string,passkeys:number,devices:Device[],witnessed?:WitnessedBinding}
  addPasskey:()=>Promise<void>
  removePasskey:(fingerprint:string)=>Promise<void>
  logout:()=>Promise<void>
}
export function Security({user,addPasskey,removePasskey,logout}:SecurityProps){
  const {run,busy,error}=useAction()
  const [success,setSuccess]=useState(false)
  const [removing,setRemoving]=useState('')
  const date=(value:string)=>new Date(value).toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'})
  return <div className="stack wl-security">
    <div className="page-head"><h1>Wallet security</h1>
      <button className="btn" disabled={!!busy} onClick={()=>run('logout',logout)}><LogOut size={16}/>Sign out</button>
    </div>
    <section className="card stack">
      <h2>{user.name}</h2>
      <div><div className="eyebrow">Wallet ID</div><code>{user.id}</code></div>
      <p className="muted">Created {date(user.createdAt)}</p>
    </section>
    <section className="card stack">
      <div className="page-head"><h2>Passkeys ({user.passkeys})</h2>
        <button className="btn primary" disabled={!!busy||user.passkeys>=10} onClick={()=>run('add',async()=>{setRemoving('');setSuccess(false);await addPasskey();setSuccess(true)})}><Plus size={16}/>{busy==='add'?'Confirm on your device':'Add passkey'}</button>
      </div>
      <p>Each passkey has its own signing key in this browser. A synced passkey alone cannot open your wallet elsewhere. Create a recovery kit to restore access and files on another device.</p>
      {busy==='add'&&<p role="status">First verify an existing passkey. Then follow the prompt to create another one.</p>}
      {error?<div className="wl-error" role="alert">{error}</div>:success&&<p role="status">Passkey added.</p>}
      {(user.devices??[]).map((d,i)=><div className="wl-device" key={d.fingerprint}>
        <KeyRound size={20}/><div><b>Passkey {i+1}</b>{d.createdAt&&' · '+date(d.createdAt)}
        <p className="muted">{[d.deviceType==='multiDevice'?'Multi-device':'Single-device',d.backedUp?'Passkey backed up':'',...(d.transports??[]).map(t=>t==='hybrid'?'nearby device':t)].filter(Boolean).join(' · ')}</p>
        <p>ML-DSA-65 · Enrollment fingerprint</p><code>{d.bindingFingerprint}</code>
        <details><summary>Key fingerprints</summary>
          <p>ML-DSA-65 device key</p><code>{d.deviceFingerprint}</code>
          <p>Passkey</p><code>{d.fingerprint}</code>
        </details>
        {user.passkeys>1 && (removing===d.fingerprint?
          <div className="wl-confirm">
            <p>Remove passkey {i+1} from this wallet? Confirm with a different passkey. This will sign you out on every device and leave the saved key in your passkey provider.</p>
            <div className="row">
              <button className="btn danger" disabled={!!busy} onClick={()=>run('remove',()=>removePasskey(d.fingerprint))}>{busy==='remove'?'Waiting for verification…':'Remove and sign out'}</button>
              <button className="btn" disabled={!!busy} onClick={()=>setRemoving('')}>Cancel</button>
            </div>
          </div>:
          <div><button className="btn small danger" disabled={!!busy} onClick={()=>{setSuccess(false);setRemoving(d.fingerprint)}}>Remove passkey {i+1}</button></div>)}
        </div>
      </div>)}
    </section>
    <WitnessedSecurity key={user.id+user.witnessed?.head} wallet={user.id} current={user.witnessed}/>
    <EnrollKit key={user.id} wallet={user.id}/>
  </div>
}
