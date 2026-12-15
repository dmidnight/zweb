import {useEffect,useRef,useState,type FormEvent} from 'react'
import {fileLimit,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {openEntry,sealEntry,verifyEntry,type Entry} from '../../../packages/dwn/client-vault.ts'
import {api,command} from './session'
import {RecoveryUnlock} from './RecoveryUnlock'
import {errorMessage} from './errors'

type Props={wallet:string,scope:Scope,records:RecordItem[],offline:boolean,refresh:()=>Promise<void>}

export default function ClientVault(props:Props){
 const [expanded,setExpanded]=useState(false)
 const [secret,unlock]=useState('')
 const generation=useRef(0)
 const request=generation.current
 function close(){generation.current++;unlock('');setExpanded(false)}
 useEffect(()=>{
  if(!secret)return
  const timer=setTimeout(close,5*60*1000)
  const hide=()=>{if(document.hidden)close()}
  document.addEventListener('visibilitychange',hide)
  window.addEventListener('pagehide',close)
  return ()=>{clearTimeout(timer);document.removeEventListener('visibilitychange',hide);window.removeEventListener('pagehide',close)}
 },[secret])
 return <section className="card stack">
  <div className="page-head"><h2>Private vault</h2>
   <button type="button" className="btn" aria-expanded={expanded} onClick={()=>expanded?close():setExpanded(true)}>{secret?'Lock vault':expanded?'Close vault':'Unlock private vault'}</button>
  </div>
  <p>Keep notes and credential files encrypted on this device before upload. The storage node sees sizes, activity and account metadata. Only use a trusted wallet build. Anyone with your storage secret and encrypted records can read them.</p>
  {expanded&&(secret?<Unlocked {...props} secret={secret}/>:<RecoveryUnlock wallet={props.wallet} onSecret={value=>{if(!document.hidden&&request===generation.current)unlock(value)}}/>)}
 </section>
}

function Unlocked({scope,records,offline,refresh,secret}:Props&{secret:string}){
 const [note,setNote]=useState(true)
 const [busy,setBusy]=useState(false)
 const [error,report]=useState('')
 const [notice,say]=useState('')
 const [selected,select]=useState('')
 const [entry,show]=useState<Entry>()
 const active=selected||records[0]?.id
 const alive=useRef(true)
 const retry=useRef('')
 const opened=useRef<Entry|undefined>(undefined)
 function clear(){
  if(opened.current?.kind==='credential')opened.current.bytes.fill(0)
  opened.current=undefined
  show(undefined)
 }
 useEffect(()=>{
  alive.current=true
  return ()=>{
   alive.current=false
   retry.current=''
   if(opened.current?.kind==='credential')opened.current.bytes.fill(0)
  }
 },[])
 async function run(fn:()=>Promise<void>){
  if(busy||offline)return
  setBusy(true);report('');say('');clear()
  try{await fn()}catch(e){if(alive.current)report(errorMessage(e))}
  finally{if(alive.current)setBusy(false)}
 }
 useEffect(()=>{
  if(selected&&(offline||!records.some(item=>item.id===selected))){
   select('')
   clear()
  }
 },[offline,selected,records])
 function save(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  const form=event.currentTarget
  void run(async()=>{
   const input=new FormData(form)
   if(!retry.current){
    if(note){
     retry.current=await sealEntry({kind:'note',title:String(input.get('title')),text:String(input.get('note'))},secret)
    }else{
     const file=input.get('credential')
     if(!(file instanceof File)||!file.size||file.size>fileLimit)throw Error('Choose a non-empty credential file up to 510 KiB.')
     const bytes=new Uint8Array(await file.arrayBuffer())
     try{retry.current=await sealEntry({kind:'credential',title:file.name,bytes},secret)}
     finally{bytes.fill(0)}
    }
   }
   if(!alive.current)return
   const ciphertext=retry.current
   const item:RecordItem=await command('/api/dwn/write',{ciphertext})
   await verifyEntry(item,ciphertext,scope)
   retry.current=''
   if(alive.current){
    form.reset();setNote(true)
    say('Saved private record '+item.seq+'. Keep a separate encrypted backup from Records.')
    await refresh()
   }
  })
 }
 function read(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  const id=active
  if(!id)return
  select(id)
  void run(async()=>{
   const item:RecordItem&{ciphertext:string}=await api('/api/dwn/read',{id})
   if(item.id!==id)throw Error('The node returned a different record.')
   const result=await openEntry(item,item.ciphertext,scope,secret)
   if(!alive.current){if(result.kind==='credential')result.bytes.fill(0);return}
   opened.current=result;show(result)
  })
 }
 function download(){
  if(entry?.kind!=='credential')return
  const link=document.createElement('a')
  const url=URL.createObjectURL(new Blob([entry.bytes],{type:'application/octet-stream'}))
  link.download=/\.(json|txt|jwt|jsonld|pdf)$/i.test(entry.title)?entry.title:entry.title+'.bin'
  link.href=url;link.click()
  setTimeout(()=>URL.revokeObjectURL(url),20000)
 }
 return <>
  <p>The vault locks after five minutes or when you leave the page. Unsaved changes will be lost. Credential copies are stored without validating them or importing them for presentation.</p>
  <form className="stack" autoComplete="off" onSubmit={save} onChange={()=>{retry.current=''}}>
   <label>Private item<select disabled={busy} value={note?'note':'credential'} onChange={e=>setNote(e.target.value==='note')}>
    <option value="note">Note</option><option value="credential">Credential file</option></select></label>
   {note?<><label>Private title<input required name="title" maxLength={220} disabled={busy}/></label>
    <label>Private note<textarea required name="note" maxLength={100000} rows={4} spellCheck={false} disabled={busy}/></label></>:
    <label>Credential file up to 510 KiB<input required type="file" name="credential" disabled={busy}/></label>}
   <button className="btn primary" disabled={busy||offline}>Encrypt and save privately</button>
  </form>
  {records.length>0&&<form className="stack" onSubmit={read}>
   <label>Open by record number<select required name="record" disabled={busy} value={active} onChange={event=>{select(event.target.value);clear()}}>
    {records.map(item=><option key={item.id} value={item.id}>Record {item.seq} · {new Date(item.createdAt).toLocaleString()}</option>)}
   </select></label>
   <p>All storage records appear here because titles and types are encrypted. Open ordinary files in Records.</p>
   <button className="btn" disabled={busy||offline}>Open privately</button>
  </form>}
  {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
  {entry&&!offline&&selected&&records.some(r=>r.id===selected)&&<article className="stack"><h3>{entry.title}</h3>
   {entry.kind==='note'?<p style={{whiteSpace:'pre-wrap'}}>{entry.text}</p>:<>
    <p>Downloads are unencrypted and remain after you lock the vault.</p>
    <button className="btn" onClick={download}>Download credential copy</button></>}
   <button className="btn" onClick={clear}>Hide private item</button>
  </article>}
 </>
}
