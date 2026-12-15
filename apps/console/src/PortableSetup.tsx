import {useEffect, useRef, useState, type FormEvent} from 'react'
import {ArrowRight, Check, Download, Fingerprint, KeyRound, ShieldCheck} from 'lucide-react'
import {create, rotate, verify, type Bundle} from '../../../packages/identity/index.ts'
import {recover, split} from '../../../packages/identity/recovery.ts'
import {lock, signSave, unlock} from '../../../packages/identity/kit.ts'
import {pin} from './portable-pin'
import {command} from './session'
import {errorMessage} from './errors'
import './portable-setup.css'

type Mode='create'|'rotate'|'recover'|'attach'|'mirror'
type Item={bundle:Bundle,published:boolean}
type Props={
  mode:Mode,user:{id:string},bundle?:Bundle,published:boolean,known?:Item[],
  onCancel:()=>void,onSaved:(item:Item)=>void
}
type DownloadFile={name:string,label:string,data:unknown}
type Preview={
  request:Item & {previous:string|null,proof:string},
  files:DownloadFile[],version:number,head:string
}

async function read(form:FormData,name:string):Promise<unknown>{
  const input=form.get(name)
  if(!(input instanceof File) || !input.size || input.size>(name==='history'?1048576:16384))
    throw Error('Choose a valid JSON file for each field.')
  try{return JSON.parse(await input.text())}
  catch{throw Error('Could not read a file. Use the original JSON downloads.')}
}

async function prepare({mode,user,bundle,published,known}:Props,form:FormData):Promise<Preview>{
  const passphrase=form.get('phrase')
  if(typeof passphrase!=='string' || passphrase.length<14)throw Error('Use at least 14 characters.')
  const fresh=mode!=='attach' && mode!=='mirror'
  if(fresh && passphrase!==form.get('confirm'))throw Error('Passphrases must match.')
  let previous=mode==='rotate'||mode==='mirror'?verify(bundle).head:null
  let publish=mode==='mirror'?!published:mode==='rotate' && published
  if(mode==='attach'||mode==='recover'){
    const input=await read(form,'history')
    const {did}=verify(input)
    verify(input,localStorage.getItem(pin(did))??undefined)
    bundle=input as Bundle
    const local=known?.find(item=>item.bundle.did===did)
    if(local){
      previous=verify(local.bundle).head
      verify(bundle,previous)
      publish=local.published
    }
  }
  const files:DownloadFile[]=[]
  let current:Uint8Array|undefined
  let next:Uint8Array|undefined
  try {
    if(mode==='create'){
      current=crypto.getRandomValues(new Uint8Array(32))
      next=crypto.getRandomValues(new Uint8Array(32))
      bundle=create(current,next)
    }else{
      if(!bundle)throw Error('Open an existing identity first.')
      if(fresh){
        current=recover(bundle,[await read(form,'shareA'),await read(form,'shareB')])
        next=crypto.getRandomValues(new Uint8Array(32))
        bundle=rotate(bundle,current,next)
      }else{
        current=await unlock(bundle,await read(form,'key'),passphrase)
      }
    }
    const {did,version,head}=verify(bundle,localStorage.getItem(pin(bundle.did))??undefined)
    if(next){
      const prefix=did.slice('did:keri:'.length)+'-v'+version+'-'
      files.push({label:'public history',name:prefix+'history.json',data:bundle},
        {label:'encrypted key',name:prefix+'key.json',data:await lock(bundle,current,passphrase)})
      for(const share of split(bundle,next)){
        files.push({label:'share '+share.index,name:prefix+'share-'+share.index+'.json',data:share})
      }
    }
    const proof=signSave(bundle,current,location.origin,user.id,previous,publish)
    return {files,version,head,request:{bundle,published:publish,previous,proof}}
  }finally{
    current?.fill(0)
    next?.fill(0)
  }
}

function FileField({label,name}:{label:string,name:string}){
  return <label>{label}<input required type="file" name={name} accept=".json,application/json"/></label>
}

export default function PortableSetup(props:Props){
  const {mode,published,bundle,onCancel,onSaved}=props
  const fresh=mode!=='attach' && mode!=='mirror'
  const [preview,setPreview]=useState<Preview>()
  const [downloads,mark]=useState<Set<string>>(new Set())
  const [confirmed,confirm]=useState(false)
  const [busy,pending]=useState(false)
  const [error,report]=useState('')
  const heading=useRef<HTMLHeadingElement>(null)
  useEffect(()=>{heading.current?.focus()},[preview])
  const title={
    create:'Create a portable DID',rotate:'Rotate your signing key',
    recover:'Recover a portable DID',attach:'Attach an existing DID',
    mirror:published?'Stop hosting this history':'Publish a public mirror'
  }[mode]
  async function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(busy)return
    report('')
    pending(true)
    try {
      if(!preview){
        setPreview(await prepare(props,new FormData(event.currentTarget)))
        return
      }
      if(fresh && (!confirmed || downloads.size!==preview.files.length))throw Error('Save and confirm all files first.')
      const candidate=preview.request.bundle
      verify(candidate,localStorage.getItem(pin(candidate.did))??undefined)
      const result:Item=await command('/api/portable/save',preview.request)
      const state=verify(result.bundle)
      if(state.head!==preview.head || state.did!==preview.request.bundle.did || result.published!==preview.request.published)
        throw Error('The saved identity differs from your request. Keep your files and refresh your wallet.')
      onSaved(result)
    }catch(e){
      report(e instanceof Error && ['AbortError','NotAllowedError'].includes(e.name)
        ?'Approval closed. Try again when ready.':errorMessage(e))
    }finally{pending(false)}
  }
  function download(file:DownloadFile){
    const url=URL.createObjectURL(new Blob([JSON.stringify(file.data)+'\n'],{type:'application/json'}))
    const anchor=document.createElement('a')
    anchor.download=file.name
    anchor.href=url
    anchor.click()
    setTimeout(()=>URL.revokeObjectURL(url),1000)
    mark(previous=>new Set(previous).add(file.name))
  }
  // The native fallback must never send passphrases or shares over HTTP.
  return <form className="card stack kel-setup" method="dialog" onSubmit={submit} autoComplete="off">
    <div className="page-head">
      <h2 ref={heading} tabIndex={-1}>{title}</h2>
      <span className="badge">{preview?'2 of 2 · Review':'1 of 2 · Keys'}</span>
    </div>
    {!preview?<fieldset disabled={busy} className="stack">
      {bundle && (mode==='mirror'||mode==='rotate')&&<code>{bundle.did}</code>}
      {mode==='create'&&<p>Your browser will generate a signing key and a separate successor key. Keep your encrypted signing key for future use and two of three recovery shares to rotate it.</p>}
      {mode==='attach'&&<p>Use your latest public history and the encrypted signing key from the same version. This keeps the current key.</p>}
      {(mode==='recover'||mode==='rotate')&&<p>Choose two different shares from your latest kit. This activates the previously committed key and prepares a new recovery kit for the same DID. Use the latest history to avoid creating a conflicting branch.</p>}
      {mode==='mirror'&&<p>Use your current encrypted signing key to authorize this change at {location.host}.</p>}
      {(mode==='attach'||mode==='recover')&&<FileField label="Public history file" name="history"/>}
      {(mode==='recover'||mode==='rotate')&&<div className="kel-pair">
        <FileField label="Recovery share A" name="shareA"/><FileField label="Recovery share B" name="shareB"/>
      </div>}
      {!fresh&&<FileField label="Encrypted key file" name="key"/>}
      <div className="kel-pass">
        <h3><KeyRound size={17}/> {fresh?'Protect your new signing key':'Unlock your signing key'}</h3>
        <p>{fresh?'Use a unique passphrase of at least 14 characters. Save it separately from the file.':'Use the passphrase you chose when you downloaded the key.'}</p>
      </div>
      <div className={fresh?'kel-pair':''}>
        <label>Passphrase<input type="password" autoComplete={fresh?'new-password':'off'} required minLength={14} name="phrase"/></label>
        {fresh&&<label>Confirm passphrase<input type="password" required minLength={14} autoComplete="new-password" name="confirm"/></label>}
      </div>
      <p className="kel-hint"><ShieldCheck size={17}/> The browser handles secrets locally. Saving sends your signed public history and proof of control to this wallet service.</p>
    </fieldset>:<>
      <div className="kel-summary" role="status">
        <strong>did:keri · Version {preview.version}</strong>
        <code>{preview.request.bundle.did}</code>
        <small>Latest event</small><code>{preview.head}</code>
      </div>
      {fresh&&<>
        <div><h3>Save your new kit</h3><p>Keep the public history with your encrypted key. Store each unencrypted recovery share in a different secure location. Anyone with two can take over the DID. Remove extra copies from downloads and synced folders.</p></div>
        <div className="kel-downloads">
          {preview.files.map(file=><button type="button" className="btn" key={file.name} disabled={busy} onClick={()=>download(file)}>
            {downloads.has(file.name)?<Check size={16}/>:<Download size={16}/>}Download {file.label}
          </button>)}
        </div>
        <label className="kel-check"><input type="checkbox" checked={confirmed} disabled={busy||downloads.size!==preview.files.length} onChange={e=>confirm(e.currentTarget.checked)}/>
          I saved all five files and will store the shares separately.</label>
      </>}
      <p className="kel-hint">{preview.request.published
        ?'Anyone who can reach '+location.host+' and knows the DID can retrieve your public history. Sharing this identifier can link activities across accounts.'
        :mode==='create'?'Private to this wallet. You can publish a mirror later.'
        :'This saves the history privately and withdraws any public mirror for this DID on this host. Others may retain copies.'}</p>
      {fresh&&mode!=='create'&&<p>Keep your previous shares private. Any two can reconstruct the new signing key. Keep this kit even if saving fails and retry here. Starting over from the previous version could create conflicting histories.</p>}
    </>}
    {error&&<p role="alert">{error}</p>}
    <div className="row">
      <button type="submit" className="btn primary" disabled={busy || !!preview && fresh && !confirmed}>
        {busy?'Working…':preview?<><Fingerprint size={17}/>Save with passkey</>:<>Continue<ArrowRight size={16}/></>}
      </button>
      <button type="button" className="btn" disabled={busy} onClick={onCancel}>Cancel</button>
    </div>
  </form>
}
