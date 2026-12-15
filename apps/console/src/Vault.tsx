import {useEffect,useRef,useState} from 'react'
import {Archive,Download,FileLock2,LockKeyhole,Plus,RefreshCw,Search,X} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import './vault.css'

type Item={
  id:string; title?:string; purpose?:string; roles:string[]; expiresAt:string; version:number
  held:boolean; createdAt:string; custodian:string; commitment?:string; status:string
}
type Catalog={items:Item[];canManage:boolean;roles:string[]}
type Action='read'|'hold'|'release'|'rotate'|'erase'
const names={read:'Open evidence',hold:'Place hold',release:'Release hold',rotate:'Rotate key',erase:'Erase evidence'}
const warning={
  read:'Only access this item for the recorded purpose. The service records access.',
  hold:'Keep this item beyond its scheduled expiry until the hold is released.',
  release:'Resume the original retention schedule. If the deadline has passed, access ends immediately.',
  rotate:'Replace the encryption key for this item. The retention schedule stays unchanged.',
  erase:'Permanently remove this evidence. This action cannot be undone. Downloaded copies are outside the vault.'
}
const endpoint='/api/vault/'
const date=(value:string)=>new Date(value).toLocaleString()
const bytes=(s:string)=>new TextEncoder().encode(s).length
const maxFile=72*1024
async function digest(data:ArrayBuffer){
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),v=>v.toString(16).padStart(2,'0')).join('')
}
async function encode(file:File){
  if(!file.size||file.size>maxFile)throw Error('Choose a non-empty file up to 72 KiB.')
  const raw=await file.arrayBuffer()
  let binary=''
  for(const byte of new Uint8Array(raw))binary+=String.fromCharCode(byte)
  return JSON.stringify({format:'web5.file.v1',filename:file.name,data:btoa(binary),sha256:await digest(raw)})
}
async function download(content:string){
  const item=JSON.parse(content)
  if(item.format!=='web5.file.v1'||typeof item.filename!=='string'||typeof item.data!=='string')throw Error('Unexpected file envelope.')
  const raw=Uint8Array.from(atob(item.data),c=>c.charCodeAt(0))
  if(await digest(raw.buffer)!==item.sha256)throw Error('File digest mismatch. Download blocked.')
  const link=document.createElement('a')
  const filename=item.filename.replace(/[\\/\x00-\x1f\u202a-\u202e\u2066-\u2069]/g,'_')
  link.download=/\.(pdf|png|jpe?g|txt|json|csv)$/i.test(filename)?filename:filename+'.bin'
  link.href=URL.createObjectURL(new Blob([raw],{type:'application/octet-stream'}))
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(()=>URL.revokeObjectURL(link.href),20000)
}
function attachment(content:string){
  try{
    const x=JSON.parse(content)
    return x?.format==='web5.file.v1'&&typeof x.filename==='string'?x:null
  }catch{return null}
}

type VaultProps={
  user:{id:string}
  workspace:{name:string,roles:string[],realm:string,book:{head:string}}
  api:typeof import('./session').api
  command:typeof import('./session').command
}

export default function Vault(props:VaultProps){
  return <Collection key={props.user.id+'/'+props.workspace.realm+'/'+props.workspace.book.head} {...props}/>
}
function Collection({workspace,user,api,command}:VaultProps){
  const {realm}=workspace
  const [data,setData]=useState<Catalog>()
  const [query,setQuery]=useState('')
  const [filter,setFilter]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  const [creating,setCreating]=useState(false)
  const [mode,setMode]=useState<'file'|'text'>('file')
  const [review,setReview]=useState<{item:Item,action:Action}>()
  const [content,show]=useState('')
  const dialog=useRef<HTMLDialogElement>(null)
  const alive=useRef(false)
  const running=useRef(false)
  const listed=data?.items||[]
  const file=attachment(content)

  async function load(term:string){
    setData(undefined)
    const next=await api(endpoint+'search',{realm,query:term})
    if(alive.current){setData(next);setFilter(term)}
  }
  async function run(fn:()=>Promise<void>){
    if(running.current)return
    running.current=true
    setBusy(true);setError('');setNotice('')
    try{await fn()}catch(e){setError(e instanceof Error&&e.message||'Evidence request failed.')}
    finally{running.current=false;setBusy(false)}
  }
  function close(){
    dialog.current?.close()
    setReview(undefined);show('');setError('')
  }
  useEffect(()=>{
    alive.current=true
    run(()=>load(''))
    return ()=>{alive.current=false}
  },[realm,user.id])
  useEffect(()=>{
    const clear=()=>{if(document.hidden){close();setCreating(false);setData(undefined)}else run(()=>load(filter))}
    document.addEventListener('visibilitychange',clear)
    return ()=>document.removeEventListener('visibilitychange',clear)
  },[realm,user.id,filter])
  useEffect(()=>{
    if(review)dialog.current?.showModal()
  },[review])
  useEffect(()=>{
    const due=listed.filter(i=>!i.held&&i.status==='available').map(i=>Date.parse(i.expiresAt)).filter(Number.isFinite)
    if(!due.length)return
    const time=Math.min(...due)-Date.now()
    const t=setTimeout(()=>{close();run(()=>load(filter))},Math.min(2147483647,Math.max(time+50,1000)))
    return ()=>clearTimeout(t)
  },[data])
  async function upload(form:FormData){
    const roles=form.getAll('role').map(String)
    if(!roles.some(r=>workspace.roles.includes(r)))throw Error('Select at least one of your own roles.')
    const content=mode==='file'?await encode(form.get('file') as File):String(form.get('text'))
    if(!content.trim()||bytes(content)>100000)throw Error('Content must be between 1 and 100,000 UTF-8 bytes.')
    if(mode==='text'&&attachment(content))throw Error('Use the file input for file attachments.')
    const expiresAt=new Date(String(form.get('expiresAt')))
    if(!(expiresAt.getTime()>Date.now()))throw Error('Choose a future expiry.')
    if(!alive.current)return
    await command(endpoint+'put',{realm,roles,content,expiresAt:expiresAt.toISOString(),
      title:String(form.get('title')).trim(),purpose:String(form.get('purpose')).trim()})
    setCreating(false);setQuery('');setNotice('Evidence saved.')
    await load('')
  }
  async function confirm(){
    if(!review)return
    const {item,action}=review
    if(action==='read'){
      const result=await api(endpoint+'read',{realm,id:item.id,purpose:item.purpose})
      if(result.version!==item.version)throw Error('This item changed. Refresh before opening.')
      if(result.commitment!==item.commitment||hash([result.salt,result.content])!==item.commitment)
        throw Error('The evidence does not match its commitment. Access blocked.')
      if(alive.current&&dialog.current?.open)show(result.content)
      return
    }
    await command(endpoint+action,{realm,id:item.id,version:item.version})
    close()
    setNotice(names[action]+' completed.')
    await load(filter)
  }
  function inspect(item:Item,action:Action){
    setError('');setNotice('');show('');setReview({item,action})
  }
  return <div className="vault stack">
    <div className="page-head">
      <div><h1>Evidence vault</h1><p className="muted">{workspace.name} · Results reflect your current roles</p></div>
      {data?.canManage&&!creating&&<button className="btn primary" disabled={busy} onClick={()=>setCreating(true)}><Plus size={16}/>Add evidence</button>}
    </div>
    <p className="muted">The service can read organization evidence. For personal notes and credential copies, use the <a href="#/storage">private vault</a>.</p>
    {creating&&data?.canManage&&<form className="card v-pane stack" onSubmit={e=>{
      e.preventDefault()
      const form=new FormData(e.currentTarget)
      run(()=>upload(form))
    }}>
      <div className="page-head"><h2>New evidence</h2><button type="button" aria-label="Close upload" disabled={busy} onClick={()=>setCreating(false)}><X size={18}/></button></div>
      <div className="v-grid">
        <label className="v-label">Title<input name="title" required maxLength={160} autoFocus/></label>
        <label className="v-label">Permitted purpose<input name="purpose" required maxLength={200}/></label>
        <label className="v-label">Expiry in local time<input type="datetime-local" name="expiresAt" required/></label>
      </div>
      <fieldset><legend>Who may read this item?</legend>
        <p className="muted">Any member holding a selected role. Include one of your roles to retain access.</p>
        <div className="row">{data.roles.map(r=><label key={r}><input type="checkbox" name="role" value={r}/>{r}{workspace.roles.includes(r)?' · you':''}</label>)}</div>
      </fieldset>
      <div className="row">{(['file','text'] as const).map(t=><label key={t}><input type="radio" checked={mode===t} onChange={()=>setMode(t)}/> {t==='file'?'File':'Text'}</label>)}</div>
      {mode==='file'?<label className="v-label">File up to 72 KiB<input type="file" name="file" required/></label>:<label className="v-label">Evidence text<textarea name="text" required maxLength={100000}/></label>}
      <div className="page-head"><p className="muted">The service encrypts stored evidence. Your passkey signs the upload.</p><button disabled={busy} className="btn primary">Sign and save</button></div>
    </form>}
    <form className="v-bar" onSubmit={e=>{e.preventDefault();run(()=>load(query.trim()))}}>
      <input type="search" maxLength={256} placeholder="Search evidence" aria-label="Search evidence" value={query} onChange={e=>setQuery(e.target.value)}/>
      <button disabled={busy} className="btn"><Search size={16}/>Search</button>
      <button disabled={busy} className="btn" type="button" onClick={()=>{setQuery('');run(()=>load(''))}}><RefreshCw size={16}/>Reset</button>
    </form>
    {error&&!review&&<p role="alert">{error}</p>}
    {notice&&<p role="status">{notice}</p>}
    {!data&&busy&&<p role="status">Checking access…</p>}
    {data&&!listed.length&&<div className="card v-center"><Archive size={28}/><h2>{filter?'No matching evidence':'No evidence available to your roles'}</h2></div>}
    {!!listed.length&&<ul className="card v-list">{listed.map(item=>{
      const available=item.status==='available'
      return <li key={item.id}>
        <span className="v-icon"><FileLock2 size={19}/></span>
        <div><div className="row"><h3>{item.title||'Unavailable evidence'}</h3><span className="badge">{item.status}</span>{item.held&&<span className="badge v-held">On hold</span>}</div>
          {item.purpose&&<p>{item.purpose}</p>}
          <div className="v-meta">Expiry · {date(item.expiresAt)} · Version {item.version}</div>
          {item.roles?.length>0&&<div className="v-meta">Readers · {item.roles.join(', ')}</div>}
          <details className="v-meta"><summary>Evidence reference</summary><code className="v-code">{item.id}</code>{item.commitment&&<code className="v-code">{item.commitment}</code>}</details>
        </div>
        {available&&<button className="btn" disabled={busy} onClick={()=>inspect(item,'read')}><LockKeyhole size={15}/>Open</button>}
        {data?.canManage&&available&&<div className="row v-actions">
          {(['rotate',item.held?'release':'hold',...(!item.held?['erase']:[])] as Action[]).map(action=><button key={action} disabled={busy} className={'btn small '+(action==='erase'?'danger':'')} onClick={()=>inspect(item,action)}>{names[action]}</button>)}
        </div>}
      </li>
    })}</ul>}
    <dialog ref={dialog} aria-labelledby="vault-review" onCancel={e=>{e.preventDefault();if(!busy)close()}}>
      {review&&<div className="stack">
        <div className="page-head"><h2 id="vault-review">{names[review.action]}</h2><button disabled={busy} aria-label="Close" onClick={close}><X size={18}/></button></div>
        <div><h3>{review.item.title}</h3><p>{review.item.purpose}</p><p className="v-meta">Expiry · {date(review.item.expiresAt)}</p></div>
        {!content?<><p>{warning[review.action]}</p>
          <div className="row"><button disabled={busy} className={'btn '+(['release','erase'].includes(review.action)?'danger':'primary')} onClick={()=>run(confirm)}>{review.action==='read'?'Confirm purpose and open':'Sign and confirm'}</button><button className="btn" disabled={busy} onClick={close}>Cancel</button></div>
        </>:file?<><strong>{file.filename}</strong><code className="v-code">SHA-256 · {file.sha256}</code>
          <p>Downloads remain on this device after expiry. Only open files from trusted sources.</p>
          <div><button className="btn primary" disabled={busy} onClick={()=>run(()=>download(content))}><Download size={16}/>Download file</button></div></>:<pre>{content}</pre>}
        {error&&<p role="alert">{error}</p>}
      </div>}
    </dialog>
  </div>
}
