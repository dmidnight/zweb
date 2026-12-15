import {useEffect,useRef,useState} from 'react'
import {CheckCircle2,Clock3,Copy,Fingerprint,MonitorSmartphone} from 'lucide-react'
import {beginLink,receiveLink,type Source,type Target} from './device-link'
import './device-link.css'

type Review=Awaited<ReturnType<Source['review']>>
type Enrollment=Awaited<ReturnType<Target['enroll']>>

// Keep the invitation and the pending device in this mounted flow only.
// Aborting prevents a late response from reopening a cancelled prompt.
function useLink(expires?:number){
  const [controller]=useState(()=>new AbortController())
  const {signal}=controller
  const [error,report]=useState('')
  const [busy,pending]=useState('')
  const [expired,expire]=useState(false)
  useEffect(()=>()=>controller.abort(),[controller])
  useEffect(()=>{
    if(expires===undefined)return
    const timeout=setTimeout(()=>{
      expire(true)
      controller.abort()
    },Math.max(0,expires-Date.now()))
    return ()=>clearTimeout(timeout)
  },[controller,expires])
  async function run(action:string,execute:()=>Promise<void>){
    if(busy||signal.aborted)return
    report('')
    pending(action)
    try{await execute()}
    catch(e){
      if(signal.aborted)return
      if(e instanceof Error&&['NotAllowedError','AbortError'].includes(e.name))
        report('Passkey verification stopped. Try again when ready.')
      else report(e instanceof Error&&e.message?e.message:'Connection interrupted. Check both devices and try again.')
    }finally{if(!signal.aborted)pending('')}
  }
  return {run,signal,error,busy,expired}
}

function TimeLeft({expires}:{expires:number}){
  const [now,tick]=useState(Date.now)
  useEffect(()=>{
    const id=setInterval(()=>tick(Date.now()),1000)
    return ()=>clearInterval(id)
  },[])
  const seconds=Math.max(0,Math.ceil((expires-now)/1000))
  return <span className="wl-time" role="timer"><Clock3 size={14}/>Expires in {Math.floor(seconds/60)}:{String(seconds%60).padStart(2,'0')}</span>
}

const privateInput={autoComplete:'off',autoCapitalize:'none',autoCorrect:'off',spellCheck:false} as const
const localHost=location.hostname==='localhost'
const workspaceUrl=location.origin+'/workspace/'
function InviteCode({code}:{code:string}){
  const field=useRef<HTMLTextAreaElement>(null)
  const [notice,say]=useState('')
  async function copy(){
    try{
      await navigator.clipboard.writeText(code)
      say('Copied')
    }catch{
      field.current?.focus()
      field.current?.select()
      say('Copy the selected code manually.')
    }
  }
  return <div>
    <label htmlFor="wl-invite">Link code</label>
    <div className="wl-code">
      <textarea id="wl-invite" readOnly rows={2} ref={field} value={code} onFocus={e=>e.currentTarget.select()} {...privateInput}/>
      <button className="btn primary" onClick={copy}><Copy size={16}/>Copy code</button>
    </div>
    {notice&&<small role="status">{notice}</small>}
  </div>
}

type SourceProps={wallet:string,disabled:boolean,refresh:()=>Promise<void>,reset:()=>void}
export function LinkSource({wallet,disabled,refresh,reset}:SourceProps){
  const [offer,setOffer]=useState<Source>()
  const [review,setReview]=useState<Review>()
  const [digits,enter]=useState('')
  const [approved,finish]=useState(false)
  const {run,signal,busy,error,expired}=useLink(approved?undefined:offer?.expires)
  function begin(){
    void run('review',async()=>{
      const source=offer??await beginLink(wallet,signal)
      if(signal.aborted)return
      setOffer(source)
      const request=await source.review()
      if(!signal.aborted)setReview(request)
    })
  }
  const exact=digits.length===8&&digits===review?.comparison
  function approve(){
    if(!review||!exact)return
    void run('approve',async()=>{
      await review.approve()
      if(signal.aborted)return
      finish(true)
      try{await refresh()}catch{throw Error('Approved. Use Refresh to see the new passkey.')}
    })
  }
  if(!offer&&!busy&&!error)return <section className="card wl-link wl-start">
    <MonitorSmartphone aria-hidden="true"/>
    <div>
      <h2>Keep access to this workspace</h2>
      <p>{localHost?'This workspace runs on this computer. You can link another browser or app here.':'Link a second device to this workspace to keep access to your account and files.'} Each device gets its own passkey and signing key.</p>
    </div>
    <button className="btn primary" disabled={disabled} onClick={begin}>Set up another device</button>
  </section>
  return <section className="card stack wl-link" aria-label="Set up another device">
    <div className="page-head">
      <h2>{approved?'Device approved':expired?'Link expired':review?'Verify the new device':'Set up another device'}</h2>
      {offer&&!expired&&!approved&&<TimeLeft expires={offer.expires}/>}
    </div>
    {approved?<p role="status"><CheckCircle2 size={18}/> Sign in on the new device to finish. You can keep using this workspace here.</p>
     :expired?<p role="alert">Start again with a fresh code. Keep both devices open until you can sign in.</p>
     :review?<form className="stack" autoComplete="off" onSubmit={e=>{e.preventDefault();approve()}}>
       <p>Enter the eight digits shown on the device you control. Approval gives that device access to this workspace account and its private files. Never use a number someone sent you.</p>
       <div>
         <label htmlFor="wl-compare">Comparison number</label>
         <input id="wl-compare" className="wl-digits" inputMode="numeric" autoFocus required placeholder="00000000" {...privateInput}
           disabled={!!busy} value={digits} onChange={e=>enter(e.target.value.replace(/\s/g,''))}
           aria-invalid={digits.length===8&&!exact}/>
         {digits.length>=8&&!exact&&<p role="alert">Numbers differ. Check the device or cancel linking.</p>}
       </div>
       <div><button className="btn primary" disabled={!!busy||!exact}><Fingerprint size={17}/>{busy?'Confirm with your passkey':'Approve device'}</button></div>
     </form>
     :offer?<>
       <p>{localHost?'In the other app or browser on this computer':'On your other device'}, open <b>{workspaceUrl}</b> and select <b>Link this device</b>. Paste this code there and check for <b>Workspace {wallet.slice(0,8)}</b>.</p>
       <InviteCode code={offer.code}/>
       <p className="muted">Keep this window open. Never send this code to anyone.</p>
     </>:busy?<p role="status">Preparing a private link…</p>:null}
    {error&&!expired&&<div className="wl-error" role="alert">{error}</div>}
    <div className="row">
      {error&&!expired&&!review&&!busy&&<button className="btn" onClick={begin}>Retry</button>}
      <button className="btn" disabled={busy==='approve'&&!expired} onClick={reset}>{approved?'Done':expired?'Close':'Cancel linking'}</button>
    </div>
  </section>
}

export function LinkTarget({cancel,signedIn}:{cancel:()=>void,signedIn:()=>Promise<void>}){
  const [code,enter]=useState('')
  const [offer,setOffer]=useState<Target>()
  const [external,chooseExternal]=useState(false)
  const [device,setDevice]=useState<Enrollment>()
  const [ready,finish]=useState(false)
  const {run,signal,busy,error,expired}=useLink(ready?undefined:offer?.expires)
  const valid=/^[A-Za-z0-9_-]{43}$/.test(code)
  function submit(){
    if(ready&&device){
      void run('login',async()=>{
        await device.login()
        if(!signal.aborted)await signedIn()
      })
    }else if(offer){
      void run('enroll',async()=>{
        const request=device??await offer.enroll(external?'cross-platform':'platform')
        if(signal.aborted)return
        setDevice(request)
        await request.wait()
        if(!signal.aborted)finish(true)
      })
    }else if(valid){
      void run('fetch',async()=>{
        const target=await receiveLink(code,signal)
        if(signal.aborted)return
        enter('')
        setOffer(target)
      })
    }
  }
  return <form className="wl-link" method="dialog" autoComplete="off" onSubmit={e=>{e.preventDefault();submit()}}>
    {ready?<><h1>Device linked</h1>
      <p role="status">This workspace is ready on your device. Sign in with the passkey you just created.</p>
      <button className="btn primary" disabled={!!busy}><Fingerprint size={18}/>{busy?'Waiting for your passkey…':'Sign in with passkey'}</button>
    </>:expired?<><h1>Link expired</h1>
      <p role="alert">Ask your signed-in device for a new link code. If you already approved, check the passkey list there before starting again.</p>
    </>:<>
      <h1>{device?'Confirm the number':offer?'Create a passkey':'Link this device'}</h1>
      {offer&&<div className="page-head wl-service"><b>{offer.name}</b><TimeLeft expires={offer.expires}/></div>}
      {device?<>
        <p>Type this number into the workspace on your signed-in device and approve the link. Never share it with anyone.</p>
        <output className="wl-digits" aria-label="Comparison number">{device.comparison}</output>
        {busy?<p role="status">Waiting for approval… Keep both windows open.</p>:<button className="btn primary">Check approval again</button>}
        <small>If you stop, cancel on the original device too. The new passkey may stay in your password manager.</small>
      </>:offer?<>
        <p>Check that the workspace account ID matches your other screen. Create a passkey on this device, then confirm it when prompted.</p>
        <label className="wl-external"><input type="checkbox" checked={external} disabled={!!busy} onChange={e=>chooseExternal(e.target.checked)}/>Use a phone or security key instead</label>
        <button className="btn primary" disabled={!!busy}><Fingerprint size={18}/>{busy?'Confirm on your device':'Create passkey'}</button>
      </>:<>
        <p>{localHost?'In the app or browser already signed in on this computer':'On the device already signed in'} at <b>{workspaceUrl}</b>, open <b>Passkeys</b> and select <b>Set up another device</b>.</p>
        <p>This code links only your account here. To pair your DID, open your <a href="/">local wallet</a>.</p>
        <label htmlFor="wl-link-code">Link code</label>
        <textarea id="wl-link-code" {...privateInput} rows={2} required autoFocus placeholder="Paste your code here" disabled={!!busy}
          value={code} onChange={e=>enter(e.target.value.trim())}/>
        {code&&!valid&&<small>Use the full 43-character code from your own workspace.</small>}
        <button className="btn primary" disabled={!valid||!!busy}>{busy?'Checking code…':'Continue'}</button>
      </>}
    </>}
    {error&&!expired&&<div role="alert" className="wl-error">{error}</div>}
    <button className="btn wl-back" type="button" disabled={busy==='login'} onClick={cancel}>{ready?'Back to workspace':expired?'Close':'Cancel linking'}</button>
  </form>
}
