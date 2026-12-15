import {useCallback,useEffect,useMemo,useRef,useState} from 'react'
import {CheckCircle2,Clock3,Copy,Fingerprint,MonitorSmartphone,QrCode,RefreshCw,ShieldCheck} from 'lucide-react'
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
import {advance,decode,deviceKey,validOrigin,verifyAuthority} from '../../../packages/wallet/authority'
import {begin,parseInvitation,receive,type Source,type Target} from './local-pair'
import {profiles,type Wallet} from './local-vault'
import {syncPolicy} from './replicas'
import {Qr,QrScanner} from './Qr'
import {errorMessage} from './errors'
import './device-panel.css'

type Review=Awaited<ReturnType<Source['review']>>
type Enrollment=Awaited<ReturnType<Target['enroll']>>
const privateInput={autoComplete:'off',autoCapitalize:'none',autoCorrect:'off',spellCheck:false} as const
const fingerprint=(key:string)=>bytesToHex(sha256(decode(key)))
const sameComputer=(origin:string)=>validOrigin(origin)&&
  /(^|\.)localhost$|^127\.|^\[::1\]$/.test(new URL(origin).hostname)

// Keep one abort signal across the entire exchange. A cancelled request can't
// use a later session's signal or reopen the passkey prompt after navigation.
function useExchange(){
  const session=useRef<AbortController|null>(null)
  const [busy,setBusy]=useState('')
  const [error,setError]=useState('')
  const reset=useCallback((message='')=>{
    session.current?.abort()
    session.current=null
    setBusy('')
    setError(message)
  },[])
  useEffect(()=>()=>session.current?.abort(),[])
  async function run(action:string,work:(signal:AbortSignal)=>Promise<void>){
    if(busy)return
    const {signal}=session.current??=new AbortController()
    setError('')
    setBusy(action)
    try{await work(signal)}
    catch(e){
      if(!signal.aborted)setError(e instanceof Error&&['AbortError','NotAllowedError'].includes(e.name)
        ?'Passkey verification stopped. Try again when ready.':errorMessage(e))
    }finally{if(!signal.aborted)setBusy('')}
  }
  return {busy,error,run,reset}
}

function Expiry({expires,expire}:{expires:number,expire:()=>void}){
  const [now,tick]=useState(Date.now)
  useEffect(()=>{
    const timer=setInterval(()=>tick(Date.now()),1000)
    const deadline=setTimeout(expire,Math.max(0,expires-Date.now()))
    return ()=>{clearInterval(timer);clearTimeout(deadline)}
  },[expires,expire])
  const seconds=Math.max(0,Math.ceil((expires-now)/1000))
  return <span className="lw-countdown" role="timer"><Clock3 size={15}/>Expires in {Math.floor(seconds/60)}:{String(seconds%60).padStart(2,'0')}</span>
}

function Invitation({code,did,relay,gateway}:{code:string,did:string,relay:string,gateway?:string}){
  const field=useRef<HTMLTextAreaElement>(null)
  const [notice,say]=useState('')
  async function copy(){
    try{
      await navigator.clipboard.writeText(code)
      say('Copied. Clear the clipboard after pasting.')
    }catch{
      field.current?.focus()
      field.current?.select()
      say('Copy the selected invitation manually.')
    }
  }
  return <div className="lw-invite">
    <Qr value={code}/>
    <div className="stack">
      <p>Open Zweb on your other device. Select <b>Link this device</b> and scan the code or paste the invitation. Check that the DID matches.</p>
      <code className="lw-id">{did}</code>
      <div>
        <p>Encrypted relay <b>{relay}</b></p>
        {gateway&&<p>Public DID lookup via <b>{gateway}</b></p>}
      </div>
      <div>
        <label htmlFor="lw-invitation">Pairing invitation</label>
        <textarea id="lw-invitation" rows={3} ref={field} readOnly value={code} onFocus={e=>e.currentTarget.select()} {...privateInput}/>
      </div>
      <div><button className="btn" onClick={copy}><Copy size={16}/>Copy invitation</button></div>
      {notice&&<small role="status">{notice}</small>}
      <p className="muted">Keep this screen open. Only share this invitation with your own device.</p>
    </div>
  </div>
}

function DeviceFingerprint({device,title}:{device:string,title:string}){
  const id=fingerprint(device)
  return <details>
    <summary>{title} fingerprint <code>{id.slice(0,8)}…{id.slice(-8)}</code></summary>
    <code className="lw-id" aria-label={title+' fingerprint'}>{id}</code>
  </details>
}

type DeviceProps={wallet:Wallet,refresh:()=>void}
export default function DevicePanel({wallet,refresh}:DeviceProps){
  const {policy,digest}=useMemo(()=>verifyAuthority(wallet.authority),[wallet.authority])
  const own=useMemo(()=>deviceKey(wallet.seed),[wallet])
  const admin=policy.devices.some(device=>device.key===own&&device.rights.includes('admin'))
  const remaining=64-wallet.authority.events.length
  const [relay,setRelay]=useState(()=>policy.services[0]?.origin||
    document.querySelector<HTMLMetaElement>('meta[name="zweb-node"]')?.content||location.origin)
  const [discover,setDiscover]=useState(false)
  const [gateway,setGateway]=useState('')
  const [source,setSource]=useState<Source>()
  const [review,setReview]=useState<Review>()
  const [digits,enter]=useState('')
  const [approved,setApproved]=useState(false)
  const [removing,setRemoving]=useState<{key:string,digest:string}>()
  const [notice,setNotice]=useState('')
  const {run,busy,error,reset}=useExchange()
  const clear=useCallback((reason='')=>{
    reset(reason)
    setSource(undefined)
    setReview(undefined)
    enter('')
    setApproved(false)
    setRemoving(undefined)
  },[reset])
  const expire=useCallback(()=>clear('Invitation expired. Check the device list before starting again.'),[clear])
  useEffect(()=>()=>source?.cancel(),[source])
  const valid=validOrigin(relay)&&(!discover||validOrigin(gateway))
  const exact=!!review&&digits===review.comparison

  // Catch up before review. If the roster changes after review, require the
  // user to inspect the new state instead of authorizing a different change.
  async function update(signal:AbortSignal,removed=false){
    setNotice(removed?'Removed locally. Updating providers…':'')
    try{
      const status=await syncPolicy(wallet)
      signal.throwIfAborted()
      setNotice(removed?'Device removed. '+status:status)
    }catch(error){
      if(removed&&!signal.aborted)setNotice('Removed locally. Provider updates are incomplete. Use Refresh access to retry.')
      throw error
    }finally{if(!signal.aborted)refresh()}
  }
  function checkCurrent(expected:string){
    if(wallet.locked||verifyAuthority(wallet.authority).digest!==expected)
      throw Error('Your wallet changed. Cancel and check the current devices before continuing.')
  }
  function invite(){
    if(!valid||!admin)return
    void run('invite',async signal=>{
      let offer=source
      if(!offer){
        await update(signal)
        offer=await begin(wallet,relay,signal,discover?gateway:undefined)
      }
      if(signal.aborted){offer.cancel();return}
      setSource(offer)
      const request=await offer.review()
      signal.throwIfAborted()
      await update(signal)
      checkCurrent(parseInvitation(offer.invitation).policy)
      setReview(request)
    })
  }
  function approve(){
    if(!admin||!review||!exact)return
    void run('approve',async signal=>{
      try{await review.approve(digits)}
      catch(e){
        // Delivery can fail after signing. Surface any actual local grant so
        // the user can revoke it if the other device didn't finish setup.
        if(!signal.aborted&&verifyAuthority(wallet.authority).policy.devices.some(d=>d.key===review.key)){
          await update(signal)
          throw Error('Access was granted locally but delivery failed. Approve again to retry delivery, or cancel and remove the unfinished device.')
        }else throw e
      }
      signal.throwIfAborted()
      setApproved(true)
      setSource(undefined)
      setReview(undefined)
      enter('')
      await update(signal)
    })
  }
  function prepareRemoval(key:string){
    if(!admin||key===own)return
    void run('check',async signal=>{
      await update(signal)
      checkCurrent(digest)
      setRemoving({key,digest})
    })
  }
  function remove(){
    if(!admin||!removing||removing.key===own)return
    void run('remove',async signal=>{
      checkCurrent(removing.digest)
      await wallet.confirm('Remove device '+fingerprint(removing.key))
      signal.throwIfAborted()
      checkCurrent(removing.digest)
      const devices=policy.devices.filter(device=>device.key!==removing.key)
      await wallet.update(advance(wallet.authority,wallet.seed,{devices}))
      signal.throwIfAborted()
      setRemoving(undefined)
      await update(signal,true)
    })
  }

  return <div className="stack lw-device-panel">
    <div className="page-head">
      <h1>Devices</h1>
      <button className="btn" disabled={!!busy||!!source||!!removing} onClick={()=>void run('refresh',update)}>
        <RefreshCw size={16}/>{busy==='refresh'?'Checking…':'Refresh access'}
      </button>
    </div>
    {admin&&remaining<=3&&<p className="lw-caution">
      {remaining===0?'The device policy is full.':remaining===1?'Only one policy change remains. Approving a device would leave no room to revoke it.':
        'Only '+remaining+' policy changes remain.'} Rotate the controller under <a href="#/identity">DID &amp; keys</a> on the device holding the controller keys to renew the limit.
    </p>}
    {admin&&!removing&&<section className="card stack lw-enroll" aria-label="Add a device">
      <div className="page-head">
        <h2>{approved?(busy==='approve'?'Updating access…':'Device approved'):review?'Check the new device':source?'Scan with your other device':'Add a device'}</h2>
        {source&&<Expiry expires={source.expires} expire={expire}/>}
      </div>
      {approved?<p role="status"><CheckCircle2 size={18}/> Finish creating a passkey on the new device. If setup fails, remove its entry below.</p>
      :review?<form className="stack" onSubmit={e=>{e.preventDefault();approve()}}>
        <p>Enter the number shown on your other device. Only use a number you can see on its screen.</p>
        <label>Comparison number
          <input className="lw-number" inputMode="numeric" autoFocus required {...privateInput} value={digits}
            disabled={!!busy} aria-invalid={digits.length>=review.comparison.length&&!exact}
            onChange={e=>enter(e.target.value.replace(/\s/g,''))}/>
        </label>
        {digits.length>=review.comparison.length&&!exact&&<p role="alert">The numbers differ. Check the other device or cancel linking.</p>}
        <div className="lw-grant">
          <b>Administrator access to {wallet.name}</b>
          <code className="lw-id">{wallet.did}</code>
          <p>This device can decrypt, change and delete files, add or remove devices and change storage providers. DID controller and successor keys stay separate.</p>
          <DeviceFingerprint device={review.key} title="New device"/>
        </div>
        <div><button className="btn primary" disabled={!!busy||!exact}><Fingerprint size={17}/>{busy?'Confirm with your passkey':'Approve device'}</button></div>
      </form>
      :source?<Invitation code={source.invitation} did={wallet.did} relay={relay} gateway={discover?gateway:undefined}/>
      :policy.devices.length>=16?<p>All 16 device slots are in use. Remove a device to make room.</p>
      :<>
        <p>Set up another device with its own passkey while you still have access. Choose a relay that both devices can reach to exchange encrypted messages.</p>
        <label>Relay origin
          <input type="url" {...privateInput} placeholder="https://relay.example" disabled={!!busy} value={relay}
            onChange={e=>setRelay(e.target.value.trim())}/>
        </label>
        <label className="lw-discover">
          <input type="checkbox" checked={discover} disabled={!!busy} onChange={e=>{
            setDiscover(e.target.checked)
            if(!gateway)setGateway(relay)
          }}/> Use public discovery
        </label>
        {discover&&<>
          <label>Discovery gateway
            <input type="url" {...privateInput} placeholder="https://gateway.example" disabled={!!busy} value={gateway}
              onChange={e=>setGateway(e.target.value.trim())}/>
          </label>
          <p className="muted">Both devices share your DID with this gateway to look up published storage providers. Publish them first under Storage providers.</p>
        </>}
        {!valid?<p role="alert">Enter an exact HTTPS origin without a path. Local development also accepts HTTP on localhost.</p>
        :(sameComputer(relay)||discover&&sameComputer(gateway))&&<p className="lw-caution">Localhost works only on this computer. To link a phone, choose HTTPS addresses both devices can reach.</p>}
        <div><button className="btn primary" disabled={!valid||!!busy||!remaining} onClick={invite}>
          <QrCode size={17}/>{busy==='invite'?'Preparing invitation…':'Show pairing QR'}
        </button></div>
      </>}
      {(source||approved||busy==='invite')&&<div className="row">
        {source&&!review&&error&&!busy&&<button className="btn" onClick={invite}>Retry connection</button>}
        <button className="btn" disabled={busy==='approve'} onClick={()=>clear()}>{approved?'Done':'Cancel linking'}</button>
      </div>}
    </section>}
    {!policy.services.length&&<p className="lw-caution">Files stay on this device until you connect storage. Without a shared node, linked devices cannot sync files or learn about later access changes.</p>}
    {policy.services.some(service=>sameComputer(service.origin))&&<p className="lw-caution">A storage provider uses localhost. A phone can pair over a shared relay, but it cannot sync files or access changes with that provider. Add a reachable HTTPS provider for use across devices.</p>}
    {notice&&<p role="status" className={notice.includes('Pending:')?'lw-caution':'muted'}>{notice}</p>}
    {error&&<p role="alert">{error}</p>}
    <section className="stack card lw-roster">
      <div className="page-head"><h2>Authorized devices</h2><span className="badge">{policy.devices.length} of 16</span></div>
      <p className="muted">Match fingerprints on each device before removing one.</p>
      {policy.devices.map(({key,rights},index)=>{
        const current=own===key
        const title=current?'This device':'Linked device'
        const number=policy.devices.slice(0,index+1).filter(device=>device.key!==own).length
        return <div key={key} className="lw-device">
          <div className="page-head">
            <div className="row"><MonitorSmartphone size={19}/><b>{title}</b>
              <span className="badge">{rights.includes('admin')?'Administrator':rights.join(', ')}</span>
            </div>
            {!current&&admin&&removing?.key!==key&&<button className="btn small danger" aria-label={'Remove device '+number}
              disabled={!!source||!!removing||!!busy||approved||!remaining} onClick={()=>prepareRemoval(key)}>Remove device</button>}
          </div>
          <DeviceFingerprint device={key} title={title}/>
          {removing?.key===key&&<div className="stack lw-revoke">
            <p>Remove this device? Storage providers block its device key once they receive the change. Files and keys it already has remain accessible. Other devices it approved keep their grants.</p>
            <p><b>This removes only the device grant.</b> The DID controller and successor keys retain their authority. If either key may be compromised, recover and rotate the DID keys from a trusted device.</p>
            {!wallet.controller&&<p>This device has no controller keys. Make sure you can recover control before removing the device that holds them.</p>}
            <div className="row">
              <button className="btn danger" disabled={!!busy} onClick={remove}>{busy?'Removing…':'Confirm removal'}</button>
              <button className="btn" disabled={!!busy} onClick={()=>clear()}>Cancel</button>
            </div>
          </div>}
        </div>
      })}
    </section>
  </div>
}

type LinkProps={cancel:()=>void,opened:(wallet:Wallet)=>void}
export function LinkDevice({cancel,opened}:LinkProps){
  const [code,enter]=useState('')
  const [target,setTarget]=useState<Target>()
  const [enrollment,setEnrollment]=useState<Enrollment>()
  const [ready,setReady]=useState(false)
  const [name,setName]=useState('Linked wallet')
  const {run,busy,error,reset}=useExchange()
  const invitation=useMemo(()=>{
    if(!code)return
    try{return parseInvitation(code)}catch{return}
  },[code])
  const expire=useCallback(()=>{
    reset('Invitation expired. Start again from the enrolled device. If you approved it, remove the unfinished device first.')
    enter('')
    setTarget(undefined)
    setEnrollment(undefined)
    setReady(false)
  },[reset])
  function readCode(text:string){
    if(busy||target)return
    if(error)reset()
    enter(text.trim())
  }
  function request(){
    if(!invitation)return
    void run('request',async signal=>{
      if((await profiles()).some(profile=>profile.did===invitation.did))
        throw Error('This wallet already exists here. Unlock the existing wallet instead.')
      signal.throwIfAborted()
      const received=target??await receive(code,signal)
      signal.throwIfAborted()
      setTarget(received)
      const device=enrollment??await received.enroll()
      signal.throwIfAborted()
      setEnrollment(device)
      await device.wait()
      signal.throwIfAborted()
      setReady(true)
    })
  }
  function install(){
    if(!ready||!enrollment||!name.trim())return
    void run('install',async signal=>{
      const wallet=await enrollment.install(name.trim())
      if(signal.aborted)wallet.lock()
      else opened(wallet)
    })
  }
  return <div className="stack lw-enroll">
    <div className="page-head">
      <h1>Link this device</h1>
      {invitation&&<Expiry expires={invitation.expires} expire={expire}/>}
    </div>
    {ready?<form className="stack" onSubmit={e=>{e.preventDefault();install()}}>
      <p role="status"><ShieldCheck size={19}/> Access approved. Create a passkey to protect this wallet here.</p>
      <label>Wallet name
        <input required value={name} maxLength={80} autoComplete="off" disabled={!!busy} onChange={e=>setName(e.target.value)}/>
      </label>
      <button className="btn primary" disabled={!!busy||!name.trim()}><Fingerprint size={17}/>{busy?'Waiting for your passkey…':'Create passkey'}</button>
    </form>:enrollment?<>
      <p>Type this number into the wallet that showed you the QR code. Approve this device there. Never send the number to anyone.</p>
      <output className="lw-number" aria-label="Comparison number">{enrollment.comparison}</output>
      {busy?<p role="status">Waiting for approval… Keep both devices open.</p>:
        <button className="btn" onClick={request}>Check approval again</button>}
    </>:<>
      <p>On your enrolled device, open <b>Devices</b> and select <b>Show pairing QR</b>. Only use an invitation you created yourself.</p>
      <QrScanner disabled={!!busy||!!target} onScan={readCode}/>
      <div>
        <label htmlFor="lw-invitation">Pairing invitation</label>
        <textarea id="lw-invitation" {...privateInput} rows={3} value={code} disabled={!!busy||!!target}
          onChange={e=>readCode(e.target.value)} placeholder="Or paste your invitation here"/>
      </div>
      {code&&!invitation&&<p role="alert">This invitation is invalid or expired. Check the code or create a new one.</p>}
      {invitation&&<div className="lw-grant">
        <b>Check the DID and addresses on your other device</b>
        <code className="lw-id">{invitation.did}</code>
        <span>Encrypted relay <b>{invitation.relay}</b></span>
        {invitation.gateway?<span>Public DID lookup via <b>{invitation.gateway}</b></span>
          :<span>Private pairing without a public DID lookup</span>}
        {(sameComputer(invitation.relay)||invitation.gateway&&sameComputer(invitation.gateway))&&
          <p className="lw-caution">Localhost reaches this computer only.</p>}
        <p>Request administrator access to files, devices and storage settings. This device will keep its own signing key.</p>
      </div>}
      <button className="btn primary" disabled={!!busy||!invitation} onClick={request}>{busy?'Verifying invitation…':'Request access'}</button>
    </>}
    {error&&<p role="alert">{error}</p>}
    {(ready||enrollment)&&<small className="muted">If you cancel after approval, remove this device from the original wallet.</small>}
    <button className="btn" disabled={busy==='install'} onClick={()=>{reset();cancel()}}>Cancel linking</button>
  </div>
}
