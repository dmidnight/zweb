import DwnHybrid from './DwnHybrid'
import ClientVault from './ClientVault'
import {readJSON} from './RecoveryUnlock'
import {unlockStorage} from '../../../packages/identity/wallet-archive.ts'
import {useEffect,useRef,useState,type FormEvent} from 'react'
import {Download,LockKeyhole,RefreshCw,ShieldCheck,Trash2,Upload} from 'lucide-react'
import {decryptFile,encryptFile,fileLimit,fingerprint,recordID,verifyReceipt,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {api,command} from './session'
import {errorMessage} from './errors'
import './storage.css'

type State={cursor:number,usedBytes:number,quotaBytes:number,records:Map<string,RecordItem>,scope:Scope}
type PageData={cursor:number,usedBytes:number,quotaBytes:number,items:RecordItem[],more:boolean,publicKeyJwk:JsonWebKey}
type Tool={item:RecordItem,kind:'download'|'delete'}
function size(n:number){
 const unit=n>=1048576?2:n>=1024?1:0
 return Number((n/1024**unit).toFixed(2))+' '+['B','KiB','MiB'][unit]
}
function save(name:string,blob:Blob){
 const url=URL.createObjectURL(blob)
 const anchor=document.createElement('a')
 anchor.href=url;anchor.download=name;anchor.click()
 setTimeout(()=>URL.revokeObjectURL(url),30000)
}
export default function Storage({user}:{user:{id:string}}){
 const [data,set]=useState<State>()
 const [tool,open]=useState<Tool>()
 const [busy,pending]=useState(false)
 const [error,report]=useState('')
 const [network,warn]=useState('')
 const [notice,say]=useState('')
 const [syncing,sync]=useState(false)
 const [fileBytes,select]=useState<number>()
 const epoch=useRef(0)
 const current=useRef<State|undefined>(undefined)
 const retry=useRef<{file:File,ciphertext:string}|undefined>(undefined)
 async function refresh(){
  const generation=++epoch.current
  sync(true)
  const prior=current.current
  let cursor=prior?.cursor??0
  const records=new Map(prior?.records)
  const pin='zweb.storage.pin/'+user.id
  try{
   for(;;){
    const page:PageData=await api('/api/dwn/list',{after:cursor,limit:100})
    if(generation!==epoch.current)return
    const key=fingerprint(page.publicKeyJwk)
    const saved=localStorage.getItem(pin)
    if(saved&&saved!==key)throw Error('Storage signing key changed. Check with the operator before using this node.')
    if(page.cursor<cursor||page.more&&page.cursor===cursor)throw Error('Stale storage snapshot.')
    const scope={publicKeyJwk:page.publicKeyJwk,origin:location.origin,account:user.id}
    for(const item of page.items){
     await verifyReceipt(item,scope)
     if(item.deleted)records.delete(item.id)
     else records.set(item.id,item)
    }
    if(generation!==epoch.current)return
    if(!saved)localStorage.setItem(pin,key)
    cursor=page.cursor
    if(!page.more){
     current.current={cursor,records,scope,usedBytes:page.usedBytes,quotaBytes:page.quotaBytes}
     set(current.current);warn('');break
    }
   }
  }catch(e){if(generation===epoch.current)warn(errorMessage(e))}
  finally{if(generation===epoch.current)sync(false)}
 }
 useEffect(()=>{
  current.current=undefined;set(undefined);void refresh()
  const timer=setInterval(()=>{if(!document.hidden)void refresh()},30000)
  return ()=>{clearInterval(timer);epoch.current++}
 },[user.id])
 async function fileSecret(fields:FormData){
  const daily=fields.get('daily')
  const phrase=String(fields.get('phrase'))
  return daily instanceof File&&daily.name ? unlockStorage(user.id,await readJSON(daily),phrase) : phrase
 }
 async function run(fn:()=>Promise<void>){
  if(busy)return
  pending(true);report('');say('')
  try{await fn()}catch(e){report(errorMessage(e))}finally{pending(false)}
 }
 function upload(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  const form=event.currentTarget
  void run(async()=>{
   if(!data)return
   const params=new FormData(form)
   const file=params.get('file'),phrase=params.get('phrase')
   if(!(file instanceof File)||typeof phrase!=='string'||phrase!==params.get('confirm'))throw Error('Choose a file and enter matching passphrases.')
   if(file.size>fileLimit)throw Error('Choose a file up to 510 KiB.')
   let ciphertext=retry.current?.file===file?retry.current.ciphertext:undefined
   if(!ciphertext){
    const bytes=new Uint8Array(await file.arrayBuffer())
    try{ciphertext=await encryptFile(file.name,bytes,await fileSecret(params))}finally{bytes.fill(0)}
    retry.current={file,ciphertext}
   }
   const item:RecordItem=await command('/api/dwn/write',{ciphertext})
   if(item.id!==recordID(ciphertext)||item.deleted)throw Error('Unexpected storage response.')
   await verifyReceipt(item,data.scope)
   retry.current=undefined
   form.reset();select(undefined);say('Encrypted record saved.')
   await refresh()
  })
 }
 async function read(item:RecordItem){
  const response:RecordItem&{ciphertext:string}=await api('/api/dwn/read',{id:item.id})
  if(!data||response.id!==item.id||response.deleted||recordID(response.ciphertext)!==item.id)throw Error('Invalid storage response.')
  await verifyReceipt(response,data.scope)
  return response.ciphertext
 }
 function action(event:FormEvent<HTMLFormElement>,selection:Tool){
  event.preventDefault()
  const params=new FormData(event.currentTarget)
  void run(async()=>{
   const {item,kind}=selection
   if(kind==='delete'&&data){
    const removed:RecordItem=await command('/api/dwn/delete',{id:item.id})
    if(removed.id!==item.id||!removed.deleted)throw Error('Deletion could not be confirmed.')
    await verifyReceipt(removed,data.scope)
    say('Record deleted.');await refresh()
   }else if(kind==='download'){
    const file=await decryptFile(item.id,await read(item),await fileSecret(params))
    try{save(file.name,new Blob([file.bytes],{type:'application/octet-stream'}))}finally{file.bytes.fill(0)}
    say('File decrypted on this device.')
   }
   open(undefined)
  })
 }
 const full=data&&data.usedBytes>=data.quotaBytes
 const rows=Array.from(data?.records.values()??[]).sort((a,b)=>b.seq-a.seq)
 return <div className="stack z-storage">
  <div className="page-head"><div><div className="eyebrow">Personal wallet</div><h1>Encrypted storage</h1></div>
   <button className="btn" disabled={syncing||busy} onClick={refresh}><RefreshCw size={16}/>{syncing?'Syncing…':'Sync records'}</button></div>
  {network&&<p role="alert">{network}</p>}
  {data&&<>
   <section className="card stack">
    <div className="page-head"><h2>{size(data.usedBytes)} of {size(data.quotaBytes)} used</h2><a href="#/lease">Manage storage lease</a></div>
    <progress aria-label="Storage used" max={Math.max(1,data.quotaBytes)} value={data.usedBytes}/>
    {full&&<p>Your available capacity is exhausted. Renew your lease or delete records to upload more files. Downloads remain available.</p>}
    <details><summary><ShieldCheck size={16}/> Storage signing key</summary>
     <p>This browser remembers the first key it sees for this wallet. Compare the fingerprint with your provider before relying on its receipts.</p>
     <code>{fingerprint(data.scope.publicKeyJwk)}</code>
    </details>
   </section>
   <ClientVault key={user.id} wallet={user.id} records={rows} scope={data.scope} offline={!!network} refresh={refresh}/>
   <DwnHybrid key={"sealed-"+user.id} scope={data.scope} records={rows} disabled={busy||!!network} full={!!full} refresh={refresh} read={read} save={save}/>
   <form className="card stack" method="dialog" onSubmit={upload} onChange={()=>{retry.current=undefined}} autoComplete="off">
    <h2><LockKeyhole size={18}/> Store a file</h2>
    <p>The browser encrypts the file and its name before upload. The node sees the size and upload time. Select a daily key from your wallet kit and enter its passphrase below for recoverable files. Otherwise keep a unique file passphrase. Wallet recovery cannot restore a forgotten file passphrase.</p>
    <label>Choose file<input type="file" required name="file" disabled={busy} onChange={e=>select(e.currentTarget.files?.[0]?.size)}/></label>
    <label>Optional daily key for upload<input type="file" accept=".json" name="daily" disabled={busy}/></label>
    <div className="z-storage-pair">
     <label>Encryption passphrase<input name="phrase" type="password" required minLength={14} autoComplete="new-password" disabled={busy}/></label>
     <label>Confirm passphrase<input name="confirm" type="password" required minLength={14} autoComplete="new-password" disabled={busy}/></label>
    </div>
    <div className="page-head"><p>14 characters minimum · 510 KiB file limit</p>
     <button className="btn primary" disabled={busy||full||!!network||Number(fileBytes)>fileLimit}><Upload size={16}/>Encrypt and upload</button></div>
    {Number(fileBytes)>fileLimit&&<p role="alert">Choose a smaller file.</p>}
   </form>
   {notice&&<p role="status">{notice}</p>}{error&&<p role="alert">{error}</p>}
   <section className="card stack">
    <div className="page-head"><h2>Records · {rows.length}</h2><span className="badge">Auto-sync every 30 seconds</span></div>
    {!rows.length&&<p>No encrypted records yet.</p>}
    {rows.map(item=><article className="stack" key={item.id}>
     <div className="page-head">
      <div><h3>Record {item.seq} · {size(item.bytes)}</h3><p>{new Date(item.createdAt).toLocaleString()}</p></div>
      <div className="row">{(['download','delete'] as const).map(kind=><button key={kind} className="btn small" disabled={busy||!!network} onClick={()=>{open({item,kind});report('');say('')}}>
       {kind==='download'?<><Download size={15}/>Download</>:<><Trash2 size={15}/>Delete</>}</button>)}</div>
     </div>
     {tool?.item.id===item.id&&<form method="dialog" key={tool.kind} className="stack z-storage-action" onSubmit={e=>action(e,tool)}>
      {tool.kind==='download'?<><label>Optional daily key for download<input type="file" name="daily" accept=".json"/></label><label>Decryption passphrase<input required name="phrase" type="password" autoComplete="off"/></label></>
       :<p>Delete this encrypted file from this node? You cannot undo this. The deletion receipt remains in the log.</p>}
      <div className="row"><button disabled={busy||!!network} className={'btn '+(tool.kind==='delete'?'danger':'primary')}>{tool.kind==='delete'?'Confirm deletion':'Decrypt and download'}</button>
       <button disabled={busy} className="btn" type="button" onClick={()=>open(undefined)}>Cancel</button></div>
     </form>}
     <details><summary>Record ID and receipt</summary>
      <code>{item.id}</code>
      <div className="row">
       <button disabled={busy} className="btn small" onClick={()=>save(item.id.slice(7)+'.receipt.json',new Blob([JSON.stringify(item.receipt)]))}>Export receipt</button>
       <button disabled={busy||!!network} className="btn small" onClick={()=>run(async()=>save(item.id.slice(7)+'.encrypted.json',new Blob([JSON.stringify({id:item.id,ciphertext:await read(item)})])))}>Export ciphertext</button>
      </div>
     </details>
    </article>)}
   </section>
  </>}
 </div>
}
