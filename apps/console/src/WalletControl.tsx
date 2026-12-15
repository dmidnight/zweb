import {useEffect,useRef,useState,type FormEvent} from 'react'
import {Download,RefreshCw,ShieldCheck} from 'lucide-react'
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
import {decode,verifyAuthority,type Service,type Verified} from '../../../packages/wallet/authority'
import {errorMessage} from './errors'
import {installWallet,profiles,type Wallet} from './local-vault'
import {openKit,prepareKit,rotateController,rotationsLeft,type Recovery} from './local-recovery'
import {sync,syncPolicy} from './replicas'

const lifetime=5*60*1000
const lastRotation='This will use the last available rotation in this DID history. Afterward this wallet cannot rotate the controller or create another recovery kit.'
const wrap={flexWrap:'wrap'} as const
type Kit=Awaited<ReturnType<typeof prepareKit>>

function download(id:string,part:string,data:unknown){
  const link=document.createElement('a')
  const url=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}))
  link.href=url
  link.download='zweb-control-'+id.slice(0,8)+'-'+part+'.json'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

function Destinations({services}:{services:Service[]}){
  if(!services.length)return null
  return <div className="stack">
    <b>Storage providers to keep</b>
    {services.map(({origin,pin})=><div className="lw-head" key={origin}>
      <span>{origin}</span><code>{pin}</code>
    </div>)}
  </div>
}

function KitDownloads({kit,close}:{kit:Kit,close:()=>void}){
  const {archive,shares}=kit
  return <div className="stack">
    <h3>Emergency recovery kit</h3>
    <p>Save the encrypted archive and keep each share in a separate safe place. Anyone with the archive and two shares can take control of your DID and decrypt your files.</p>
    <div className="row" style={wrap}>
      <button className="btn" onClick={()=>download(archive.id,'archive',archive)}><Download size={16}/>Download archive</button>
      {shares.map(share=><button key={share.index} className="btn" onClick={()=>download(archive.id,'share-'+share.index,share)}>
        <Download size={16}/>Download share {share.index}
      </button>)}
    </div>
    <p className="muted">Move each share out of Downloads before saving another. Keep a separate record of your DID and key history head. Files themselves are excluded. This view closes after five minutes.</p>
    <div><button className="btn" onClick={close}>Close kit</button></div>
  </div>
}

export default function WalletControl({wallet,refresh}:{wallet:Wallet,refresh:()=>void}){
  const [busy,working]=useState(false)
  const [message,report]=useState('')
  const [error,fail]=useState('')
  const [kit,setKit]=useState<Kit>()
  const [review,show]=useState<Verified>()
  const [checked,check]=useState(false)
  const [warning,warn]=useState('')
  useEffect(()=>{
    if(!kit)return
    const timer=setTimeout(()=>setKit(undefined),lifetime)
    return ()=>clearTimeout(timer)
  },[kit])

  async function run(action:()=>Promise<void>){
    if(busy)return
    working(true);fail('');report('')
    try{await action()}
    catch(e){fail(errorMessage(e))}
    finally{working(false)}
  }
  async function backup(){
    await wallet.confirm('Prepare an emergency recovery kit')
    const prepared=await prepareKit(wallet)
    if(!wallet.locked)setKit(prepared)
  }
  async function reviewGrants(){
    check(false);warn('')
    if(verifyAuthority(wallet.authority).policy.services.length){
      try{
        const result=await syncPolicy(wallet)
        if(result.startsWith('Pending:'))warn(result+' Check for missing revocations before continuing.')
      }
      catch{warn('Could not verify all remote grants. Rotating from this copy may restore access for a device removed elsewhere. Check all devices before continuing.')}
      refresh()
    }
    if(!wallet.locked)show(verifyAuthority(wallet.authority))
  }
  async function rotate(){
    if(!review||!checked)return
    await wallet.confirm('Rotate controller keys')
    await rotateController(wallet,review.digest)
    show(undefined);check(false);refresh()
    const result='Controller rotated. '+(rotationsLeft(wallet.authority.bundle)>0
      ?'Replace any recovery kits and update your saved history head.'
      :'Keep your devices and files safe. Controller recovery is no longer available.')
    report(result)
    if(review.policy.services.length){
      try{report(result+' '+await sync(wallet))}
      catch{fail('Sync is incomplete. Retry in Storage providers to share the new keys.')}
      refresh()
    }
  }
  const controls=wallet.controller&&wallet.successor
  const remaining=rotationsLeft(wallet.authority.bundle)
  return <section className="card stack" style={{padding:20,overflowWrap:'anywhere'}}>
    <h2>Controller keys</h2>
    {!controls?<p>This linked device has its own signing key. Open the controller device to rotate keys or prepare a recovery kit.</p>
    :!remaining?<p>This DID history is full. You can still use your devices. This wallet cannot rotate the controller or create a recovery kit.</p>
    :kit?<KitDownloads kit={kit} close={()=>setKit(undefined)}/>
    :review?<div className="stack">
      <h3>Review access before rotating</h3>
      <p>These devices keep their permissions. Rotation advances your DID history through the committed successor to a fresh controller. Replace older recovery kits afterward.</p>
      {remaining===1&&<p className="lw-error" role="alert">{lastRotation}</p>}
      {warning&&<p className="lw-error" role="alert">{warning}</p>}
      {review.policy.devices.map(device=><div key={device.key} className="lw-head">
        <b>{device.rights.join(' · ')}</b><code>{bytesToHex(sha256(decode(device.key)))}</code>
      </div>)}
      <Destinations services={review.policy.services}/>
      {review.policy.services.length>0&&<p>After rotation, sync will share the new permissions and encrypted records with these providers. Republish any public service record from Storage providers.</p>}
      <label className="row"><input type="checkbox" checked={checked} disabled={busy} onChange={e=>check(e.target.checked)}/>I verified the current device grants</label>
      <div className="row" style={wrap}>
        <button className="btn primary" disabled={busy||!checked} onClick={()=>void run(rotate)}>Confirm rotation</button>
        <button className="btn" disabled={busy} onClick={()=>{show(undefined);fail('')}}>Cancel</button>
      </div>
    </div>
    :<>
      <p>Rotate the keys that control your identity while keeping your DID, devices and files.</p>
      <div><button className="btn" disabled={busy} onClick={()=>void run(reviewGrants)}><RefreshCw size={16}/>Rotate controller</button></div>
      <h3>Emergency recovery</h3>
      <p><a href="#/security">Link another trusted device</a> for everyday access. A linked device can’t replace a lost controller. An optional kit can restore control with two of three shares. Store shares separately and back up your encrypted files elsewhere.</p>
      <div><button className="btn" disabled={busy} onClick={()=>void run(backup)}><ShieldCheck size={16}/>Prepare recovery kit</button></div>
    </>}
    {message&&<p role="status">{message}</p>}
    {busy&&<p className="muted" role="status">Working…</p>}
    {error&&<p className="lw-error" role="alert">{error}</p>}
  </section>
}

async function readPart(file:FormDataEntryValue|null,maxBytes:number):Promise<unknown>{
  if(!(file instanceof File)||!file.size||file.size>maxBytes)throw Error('Unexpected file size.')
  return JSON.parse(await file.text())
}

export function RestoreWallet({cancel,opened}:{cancel:()=>void,opened:(wallet:Wallet)=>void}){
  const [draft,show]=useState<Recovery>()
  const active=useRef(true)
  const current=useRef<Recovery|undefined>(undefined)
  const [origins,select]=useState<string[]>([])
  const [approved,approve]=useState(false)
  const [checked,check]=useState(false)
  const [busy,working]=useState(false)
  const [error,fail]=useState('')
  useEffect(()=>{
    active.current=true
    return ()=>{active.current=false;current.current?.close()}
  },[])
  useEffect(()=>{
    if(!draft||busy)return
    const timer=setTimeout(()=>{
      draft.close();show(undefined);check(false)
      fail('Recovery timed out. Open your kit again to continue.')
    },lifetime)
    return ()=>clearTimeout(timer)
  },[draft,busy])

  async function open(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(busy)return
    const data=new FormData(event.currentTarget)
    working(true);fail('')
    try{
      const [archive,a,b]=await Promise.all([readPart(data.get('archive'),3*1024*1024),
        readPart(data.get('first'),4096),readPart(data.get('second'),4096)])
      const profilesHere=await profiles()
      const candidate=await openKit(archive,[a,b])
      if(!active.current){candidate.close();return}
      if(profilesHere.some(p=>p.did===candidate.did)){
        candidate.close()
        fail('This wallet already exists here. Unlock it or use a fresh device to recover.')
        return
      }
      current.current=candidate
      select([]);approve(false)
      show(candidate)
    }catch{
      // Never present parser errors that could contain part of a secret.
      fail('Check the encrypted wallet archive and choose two different shares from the same kit.')
    }finally{working(false)}
  }
  async function restore(){
    if(!draft||!checked||busy)return
    working(true);fail('');approve(true)
    try{
      const wallet=await draft.install((name,authority,seed,files,controls)=>
        installWallet(name,authority,seed,files,controls,()=>active.current&&current.current===draft),origins)
      if(active.current)opened(wallet)
      else wallet.lock()
    }catch(e){fail(errorMessage(e))}
    finally{working(false)}
  }
  return <div className="stack" style={{overflowWrap:'anywhere'}}>
    <h1>Restore wallet</h1>
    {draft?<div className="stack">
      <p><strong>{draft.name}</strong> · Kit created {new Date(draft.created).toLocaleString()}</p>
      <div className="lw-head"><b>DID</b><code>{draft.did}</code></div>
      <div className="lw-head"><b>Key history head</b><code>{draft.head}</code></div>
      <p>Compare both values with your latest trusted copy. An older kit can create a conflicting identity history. Do not use the same kit twice.</p>
      {draft.services.length>0&&<div className="stack">
        <b>Which providers do you still trust?</b>
        <p>Check each address and key against a trusted copy. Choose none for a local wallet. An omitted provider may still have your files and honor old permissions until you reconnect.</p>
        {draft.services.map(({origin,pin})=><div className="lw-head" key={origin}>
          <label className="row"><input type="checkbox" checked={origins.includes(origin)} disabled={busy||approved}
            onChange={e=>{
              select(e.target.checked?[...origins,origin]:origins.filter(value=>value!==origin))
              check(false)
            }}/>{origin}</label>
          <code>{pin}</code>
        </div>)}
        {approved&&<p className="muted">To change providers, cancel and open the kit again.</p>}
      </div>}
      <p>Recovery sets up a new passkey and controller. Only this device will have access under the new grants. Old devices keep any keys and data they already have.</p>
      <p>Sync with your providers afterward to update access and fetch files. Record the new history head and retire the old kit.</p>
      {draft.remaining===1&&<p className="lw-error" role="alert">{lastRotation}</p>}
      <label className="row"><input type="checkbox" disabled={busy} checked={checked} onChange={e=>check(e.target.checked)}/>I verified the latest DID and head</label>
      <div><button className="btn primary" disabled={busy||!checked} onClick={()=>void restore()}>Confirm recovery</button></div>
    </div>:<form className="stack" onSubmit={open}>
      <p>If you still have your controller, choose Link this device instead. For emergency recovery, open your archive and two matching shares locally.</p>
      {[['archive','Wallet archive'],['first','First share'],['second','Second share']].map(([name,title])=>
        <div key={name} className="lw-field">
          <label htmlFor={'restore-'+name}>{title}</label>
          <input type="file" required disabled={busy} accept=".json,application/json" id={'restore-'+name} name={name}/>
        </div>)}
      <div><button className="btn primary" disabled={busy}>Open recovery kit</button></div>
    </form>}
    {error&&<p className="lw-error" role="alert">{error}</p>}
    <div><button className="btn" disabled={busy} onClick={()=>{current.current?.close();cancel()}}>Cancel</button></div>
  </div>
}
