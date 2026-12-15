import {useEffect, useMemo, useRef, useState, type FormEvent} from 'react'
import {ArrowRight, Check, Download, Fingerprint, KeyRound, ShieldCheck} from 'lucide-react'
import {create, rotate, verify, type Bundle} from '../../../packages/identity/index.ts'
import {recover, split} from '../../../packages/identity/recovery.ts'
import {lock, signSave, unlock} from '../../../packages/identity/kit.ts'
import {pin} from './portable-pin'
import {storageKey} from './device-keys'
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
  files:DownloadFile[],version:number,head:string,sealed:unknown
}

const backupProfile='zweb.solo.backup/1'
// Never persist the seed or any successor shares. This cache only saves
// having to select the encrypted backup again when changing visibility.
function slot(user:string,did:string,head:string){
  return 'zweb.solo.encrypted/1/'+user+'/'+pin(did)+'/'+head
}
function cached(user:string,did:string,head:string):unknown{
  try{return JSON.parse(localStorage.getItem(slot(user,did,head))??'null')}
  catch{return null}
}
async function read(input:FormDataEntryValue|null,limit:number):Promise<unknown>{
  if(!(input instanceof File) || !input.size || input.size>limit)
    throw Error('Choose a valid JSON file for each field.')
  try{return JSON.parse(await input.text())}
  catch{throw Error('Could not read a file. Use the original JSON downloads.')}
}
async function backup(form:FormData,requireKey:boolean){
  const data=await read(form.get('history'),1048576)
  if(data&&typeof data==='object'&&'profile' in data&&data.profile===backupProfile&&
    'bundle' in data&&'key' in data&&Object.keys(data).length===3)
    return {history:data.bundle,key:data.key}
  if(requireKey)throw Error('Select the DID backup that contains your encrypted signing key.')
  return {history:data,key:null}
}

async function prepare({mode,user,bundle,published,known}:Props,form:FormData):Promise<Preview>{
  const fresh=mode!=='attach' && mode!=='mirror'
  const wrappingKey=await storageKey(user.id)
  let sealed:unknown
  let previous=mode==='rotate'||mode==='mirror'?verify(bundle).head:null
  let publish=mode==='mirror'?!published:mode==='rotate' && published
  if(mode==='attach'||mode==='recover'){
    const {history:input,key}=await backup(form,mode==='attach')
    sealed=key
    const {did}=verify(input)
    verify(input,localStorage.getItem(pin(did))??undefined)
    bundle=input as Bundle
    const local=known?.find(item=>item.bundle.did===did)
    if(local){
      previous=verify(local.bundle).head
      verify(bundle,previous)
      publish=local.published
    }
  }else if(mode==='mirror'&&bundle){
    const file=form.get('history')
    if(file instanceof File&&file.size){
      const {history,key}=await backup(form,true)
      const state=verify(history)
      if(state.did!==bundle.did || state.head!==previous)throw Error('Use the backup for this DID version.')
      sealed=key
    }else if(previous)sealed=cached(user.id,bundle.did,previous)
    if(!sealed)throw Error('Select the current DID backup to restore the signing key.')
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
        const shares=form.getAll('shares')
        if(shares.length!==2)throw Error('Choose two different recovery shares.')
        current=recover(bundle,await Promise.all(shares.map(file=>read(file,16384))))
        next=crypto.getRandomValues(new Uint8Array(32))
        bundle=rotate(bundle,current,next)
      }else{
        try{current=await unlock(bundle,sealed,wrappingKey)}
        catch{throw Error('This workspace cannot unlock the signing key. Use its latest DID backup or recover with two shares.')}
      }
    }
    const {did,version,head}=verify(bundle,localStorage.getItem(pin(bundle.did))??undefined)
    if(next){
      const prefix=did.slice('did:zweb:solo:'.length)+'-v'+version+'-'
      sealed=await lock(bundle,current,wrappingKey)
      files.push({label:'DID backup',name:prefix+'backup.json',data:{profile:backupProfile,bundle,key:sealed}})
      for(const share of split(bundle,next)){
        files.push({label:'share '+share.index,name:prefix+'share-'+share.index+'.json',data:share})
      }
    }
    const proof=signSave(bundle,current,location.origin,user.id,previous,publish)
    return {files,version,head,sealed,request:{bundle,published:publish,previous,proof}}
  }finally{
    current?.fill(0)
    next?.fill(0)
  }
}

function FileField({label,name,required=true}:{label:string,name:string,required?:boolean}){
  return <label>{label}<input required={required} type="file" name={name} accept=".json,application/json"/></label>
}
function Shares(){
  const [separate,set]=useState(false)
  return <>
    <label>Choose two recovery shares<input required multiple type="file" name="shares" accept=".json,application/json" onChange={e=>set(e.currentTarget.files?.length===1)}/></label>
    {separate&&<FileField label="Choose the second share" name="shares"/>}
  </>
}

export default function PortableSetup(props:Props){
  const {mode,published,bundle,onCancel,onSaved}=props
  const fresh=mode!=='attach' && mode!=='mirror'
  const available=useMemo(()=>mode==='mirror'&&!!bundle&&!!cached(props.user.id,bundle.did,verify(bundle).head),[mode,bundle,props.user.id])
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
        throw Error('The saved identity differs from your request. Keep your files and refresh your workspace.')
      try{
        const previous=preview.request.previous
        localStorage.setItem(slot(props.user.id,state.did,state.head),JSON.stringify(preview.sealed))
        if(previous&&previous!==state.head)localStorage.removeItem(slot(props.user.id,state.did,previous))
      }catch{ /* A full local cache only means the next action requires the DID backup. */ }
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
  // The native fallback must never send the backup or shares over HTTP.
  return <form className="card stack kel-setup" method="dialog" onSubmit={submit} autoComplete="off">
    <div className="page-head">
      <h2 ref={heading} tabIndex={-1}>{title}</h2>
      <span className="badge">{preview?'2 of 2 · Review':'1 of 2 · Keys'}</span>
    </div>
    {!preview?<fieldset disabled={busy} className="stack">
      {bundle && (mode==='mirror'||mode==='rotate')&&<code>{bundle.did}</code>}
      {mode==='create'&&<p>Your browser will generate an ML-DSA-65 signing key and an independent successor key. Save the DID backup, then store three recovery shares separately.</p>}
      {mode==='attach'&&<p>Use the latest DID backup created with this workspace account to restore its current signing key. To move to a different account, choose Recover identity.</p>}
      {(mode==='recover'||mode==='rotate')&&<p>Choose two different shares from your latest DID backup. This activates the previously committed key and prepares a new recovery kit for the same DID. Use the latest history to avoid creating a conflicting branch.</p>}
      {mode==='mirror'&&<p>{available?'This browser has your encrypted signing key.':'Choose your current DID backup.'} Approve the change at {location.host} with your passkey.</p>}
      {mode==='recover'&&<FileField label="Public history or DID backup" name="history"/>}
      {(mode==='recover'||mode==='rotate')&&<Shares/>}
      {!fresh&&<FileField label={available?'Use a DID backup instead (optional)':'DID backup'} name="history" required={!available}/>}
      <div className="kel-pass">
        <h3><KeyRound size={17}/> Encrypted on this device</h3>
        <p>This browser encrypts the signing key with your workspace storage key and keeps a local copy. Link another device to protect access to your account. Save your DID backup and its separate shares for rotation.</p>
      </div>
      <p className="kel-hint"><ShieldCheck size={17}/> The browser handles secrets locally. Saving sends your signed public history and proof of control to this workspace.</p>
    </fieldset>:<>
      <div className="kel-summary" role="status">
        <strong>did:zweb:solo · ML-DSA-65 · Version {preview.version}</strong>
        <code>{preview.request.bundle.did}</code>
        <small>Latest event</small><code>{preview.head}</code>
      </div>
      {fresh&&<>
        <div><h3>Save your new kit</h3><p>The DID backup contains your public history and encrypted signing key. Keep it private. Store each unencrypted recovery share in a different secure location. Anyone with two can take over the DID. Remove extra copies from downloads and synced folders.</p></div>
        <div className="kel-downloads">
          {preview.files.map(file=><button type="button" className="btn" key={file.name} disabled={busy} onClick={()=>download(file)}>
            {downloads.has(file.name)?<Check size={16}/>:<Download size={16}/>}Download {file.label}
          </button>)}
        </div>
        <label className="kel-check"><input type="checkbox" checked={confirmed} disabled={busy||downloads.size!==preview.files.length} onChange={e=>confirm(e.currentTarget.checked)}/>
          I saved the DID backup and will store the three shares separately.</label>
      </>}
      <p className="kel-hint">{preview.request.published
        ?'Anyone who can reach '+location.host+' and knows the DID can retrieve your public history. Sharing this identifier can link activities across accounts.'
        :mode==='create'?'This service receives the history. You can publish a public mirror later.'
        :'This service saves the history and withdraws any public mirror for this DID on this host. Others may retain copies.'}</p>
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
