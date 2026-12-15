import {useCallback,useEffect,useMemo,useRef,useState,type ChangeEvent,type DragEvent} from 'react'
import {CheckCircle2,CloudUpload,Download,FileText,FolderOpen,HardDrive,LockKeyhole,NotebookPen,RefreshCw,Search,ShieldCheck,Trash2,Upload} from 'lucide-react'
import {fingerprint,type RecordItem} from '../../../packages/dwn/index.ts'
import {deviceKey} from '../../../packages/wallet/authority.ts'
import SealedFiles from './SealedFiles'
import {NewNote,OpenNote} from './ClientVault'
import {storageKey} from './device-keys'
import type {Wallet} from './local-vault'
import {replicaStatus,sync as syncProviders} from './replicas'
import {localDrive} from './drive-local'
import {withLocalMutation} from './drive-lock'
import {downloadName,droppedFiles,maxRecords,pickedFiles,type Source} from './drive-files'
import {batch,deletionIds,downloadChunks,downloadFile,encryptedChunks,readRecord,streamFiles,syncDrive,type Drive,type Entry} from './drive-sync'
import {prepareDelete,prepareUpload,retryableTransferError,type Transfer} from './drive-transfer'
import {zipChunks} from './drive-zip'
import {errorMessage} from './errors'
import './storage.css'

function size(n:number) {
  const units=['B','KiB','MiB','GiB','TiB','PiB']
  let unit=0
  while(n>=1024&&unit<units.length-1){n/=1024;unit++}
  return Number(n.toFixed(2))+' '+units[unit]
}
function save(name:string,blob:Blob) {
  const url=URL.createObjectURL(blob)
  const anchor=document.createElement('a')
  anchor.href=url;anchor.download=name;anchor.click()
  setTimeout(()=>URL.revokeObjectURL(url),30000)
}
function saveJSON(name:string,data:unknown) {
  save(name,new Blob([JSON.stringify(data)],{type:'application/json'}))
}
type Job={
  action:'upload'|'delete'
  controller:AbortController
  transfer?:Transfer
  resume?:()=>Promise<void>
}
type PickerWindow=Window&{showSaveFilePicker?:(options:{suggestedName:string})=>Promise<FileSystemFileHandle>}
const pageSize=500

async function* receipts(data:Drive,entry:Entry) {
  const encoder=new TextEncoder()
  yield encoder.encode('['+JSON.stringify(entry.item.receipt))
  for(const ids of [entry.indexes,entry.chunks])for(const id of ids) {
    const row=data.records.get(id)
    if(!row)throw Error('Missing storage receipt. Sync records and try again.')
    yield encoder.encode(','+JSON.stringify(row.receipt))
  }
  yield encoder.encode(']')
}
function Usage({data}:{data:Drive}) {
  const hosted=data.storageMode==='hosted'&&data.quotaBytes!==null
  return <div className="z-drive-usage">
    <div className="page-head">
      <span className="row"><HardDrive size={16}/>{data.source?'This device':hosted?'Hosted':'Self-hosted'} · {size(data.usedBytes)}{hosted&&' of '+size(data.quotaBytes!)} used</span>
      {hosted&&<a href="#/lease">Storage plan</a>}
    </div>
    {hosted&&<progress aria-label="Storage used" max={Math.max(1,data.quotaBytes!)} value={data.usedBytes}/>}
  </div>
}
function count(n:number,noun='item') {return n+' '+noun+(n===1?'':'s')}

type StorageProps={user:{id:string}}|{wallet:Wallet,refresh?:()=>void}

export default function Storage(props:StorageProps) {
  if('user' in props)return <WalletDrive key={props.user.id} account={props.user.id}/>
  const {wallet,refresh}=props
  return <WalletDrive key={wallet.did} account={wallet.did} wallet={wallet} updated={refresh}/>
}

function WalletDrive({account,wallet,updated}:{account:string,wallet?:Wallet,updated?:()=>void}) {
  const source=useMemo(()=>wallet?localDrive(wallet):undefined,[wallet])
  const device=useMemo(()=>wallet&&!wallet.locked?deviceKey(wallet.seed):undefined,[wallet])
  const rights=wallet?.authority.events.at(-1)?.body.devices.find(d=>d.key===device)?.rights
  const mayAdd=!wallet||!!rights?.includes('write')
  const mayDelete=!wallet||!!rights?.includes('delete')
  const fileKey=()=>source?source.key():storageKey(account)
  const [data,set]=useState<Drive>()
  const [busy,pending]=useState(false)
  const [error,report]=useState('')
  const [network,warn]=useState('')
  const [notice,say]=useState('')
  const [syncing,sync]=useState(false)
  const [provider,setProvider]=useState({busy:!!wallet,message:'Checking replicas…',error:false})
  const providerEpoch=useRef(0),providerActive=useRef(false)
  const [dragging,drag]=useState(false)
  const [query,search]=useState('')
  const [shown,showMore]=useState(pageSize)
  const [selected,select]=useState(new Set<string>())
  const [confirm,ask]=useState(false)
  const [draft,compose]=useState(false)
  const [note,show]=useState<{id:string,text:string}>()
  const closeNote=useCallback(()=>show(undefined),[])
  const active=useRef(true),working=useRef(false),epoch=useRef(0),syncActive=useRef(false)
  const current=useRef<Drive|undefined>(undefined)
  const picker=useRef<HTMLInputElement>(null),folder=useRef<HTMLInputElement>(null)
  const job=useRef<Job|undefined>(undefined)
  const [stopping,stop]=useState(false)

  async function refresh(deleted?:string[],previous=current.current) {
    const generation=++epoch.current
    syncActive.current=true;sync(true)
    try {
      const next=await syncDrive(account,await fileKey(),previous,deleted,source)
      if(generation!==epoch.current)return
      if(current.current&&next.cursor<current.current.cursor)throw Error('Stale storage snapshot.')
      current.current=next
      set(next);warn('')
      select(prior=>new Set([...prior].filter(id=>next.files.has(id))))
      show(prior=>prior&&next.files.has(prior.id)?prior:undefined)
      return next
    } catch(e) {
      if(generation===epoch.current){warn(errorMessage(e));closeNote()}
    } finally {
      if(generation===epoch.current){syncActive.current=false;sync(false)}
    }
  }

  // Show local results as soon as they are verified. Only the latest request
  // can update the sync status. A transfer confirms its own receipt set from
  // the pre-transfer cursor, so never supersede it.
  async function replicate() {
    if(!wallet||wallet.locked||!active.current)return
    const generation=++providerEpoch.current
    const authority=wallet.authority
    providerActive.current=true
    setProvider({busy:true,message:'Checking replicas…',error:false})
    let message:string,error=false
    try {message=await syncProviders(wallet)}
    catch(e) {error=true;message='Provider sync failed. '+errorMessage(e)}
    if(generation!==providerEpoch.current)return
    if(wallet.authority!==authority)updated?.()
    if(!wallet.locked&&!working.current&&!job.current&&!syncActive.current&&
      wallet.authority.events.at(-1)?.body.services.length)await refresh()
    if(generation!==providerEpoch.current)return
    providerActive.current=false
    setProvider({busy:false,message,error})
  }
  async function load() {
    if(await refresh())void replicate()
    else if(wallet&&!providerActive.current&&active.current)
      setProvider({busy:false,message:'Waiting for local storage.',error:true})
  }
  useEffect(()=>{
    active.current=true
    void load()
    const timer=setInterval(()=>{
      if(!document.hidden&&!wallet?.locked&&!syncActive.current&&!providerActive.current&&!working.current&&!job.current)void load()
    },30000)
    return ()=>{
      active.current=false;clearInterval(timer);epoch.current++;providerEpoch.current++
      job.current?.controller.abort()
      void job.current?.transfer?.cancel().catch(()=>{})
    }
  },[account,wallet])

  async function run(fn:()=>Promise<void>) {
    if(working.current||!active.current)return
    working.current=true
    pending(true);report('');say('');ask(false)
    try {await fn()} catch(e) {
      if(e instanceof DOMException&&e.name==='AbortError')say('Cancelled.')
      else {say('');report(errorMessage(e))}
    }
    finally {working.current=false;pending(false)}
  }

  async function start(action:Job['action'],prepare:(signal:AbortSignal)=>Promise<Transfer>,confirm:(ids:string[])=>Promise<void>) {
    const task:Job={action,controller:new AbortController()}
    const {signal}=task.controller
    job.current=task
    let transfer:Transfer
    try {transfer=await prepare(signal)}
    catch(error) {
      if(signal.aborted)return
      job.current=undefined
      throw error
    }
    if(signal.aborted)return
    task.transfer=transfer
    let committed=false
    task.resume=async()=>{
      try {
        if(!committed)await (wallet?withLocalMutation(wallet,transfer.send):transfer.send())
        if(signal.aborted)return
        committed=true
        say('Verifying storage receipts…')
        await confirm(transfer.ids)
        if(!signal.aborted){job.current=undefined;void replicate()}
      } catch(error) {
        if(signal.aborted)return
        // Retry the same plan on transport failure. Once published, retry
        // only the receipt check, never a new wallet approval.
        if(!committed&&!retryableTransferError(error)){
          await transfer.cancel().catch(()=>{})
          job.current=undefined
        }
        throw error
      }
    }
    await task.resume()
  }
  async function cancel(task:Job) {
    stop(true);task.controller.abort()
    report('');say('Stopping…')
    try {
      await task.transfer?.cancel()
      say('Stopped. Check the file list for changes the node already confirmed.')
    } catch(error) {
      say('');report('Could not confirm cancellation. '+errorMessage(error))
    } finally {
      if(active.current)await refresh()
      job.current=undefined;stop(false)
    }
  }
  async function upload(sources:Source[]|DataTransfer,isNote=false) {
    if(!data)return
    let total=0
    await start('upload',async signal=>{
      say('Reading your selection…')
      const files=Array.isArray(sources)?sources:await droppedFiles(sources,signal)
      total=files.length
      return prepareUpload(await fileKey(),data.scope,files,say,signal,source)
    },async ids=>{
      // Replay from the pre-transfer cursor on retry. A prior page might
      // have omitted an earlier receipt while advancing to a later one.
      const after=await refresh(undefined,data)
      if(!active.current||job.current?.controller.signal.aborted)return
      if(!after||ids.some(id=>!after.records.has(id))||ids.reduce((n,id)=>n+Number(after.files.has(id)),0)!==total)
        throw Error('The node accepted your upload. Retry to verify every file and receipt.')
      if(isNote)compose(false)
      search('');showMore(pageSize)
      say(isNote?'Note saved.':'Stored '+count(total,'file')+'.')
    })
  }
  function choose(e:ChangeEvent<HTMLInputElement>) {
    const input=e.currentTarget
    const files=input.files&&pickedFiles(input.files)
    input.value=''
    if(files?.length)void run(()=>upload(files))
  }
  const full=!!data&&data.storageMode==='hosted'&&data.quotaBytes!==null&&data.usedBytes>=data.quotaBytes
  const task=job.current
  const locked=busy||!!network||!!task
  const cannotAdd=locked||full||!mayAdd
  function drop(event:DragEvent) {
    event.preventDefault();drag(false)
    if(!cannotAdd)void run(()=>upload(event.dataTransfer))
  }
  const entries=useMemo(()=>Array.from(data?.files.values()??[]).sort((a,b)=>b.item.seq-a.item.seq),[data])
  const visible=useMemo(()=>entries.filter(e=>e.path.toLowerCase().includes(query.trim().toLowerCase())),[entries,query])
  const chosen=useMemo(()=>visible.filter(e=>selected.has(e.item.id)),[visible,selected])
  const all=visible.length>0&&chosen.length===visible.length
  function toggle(items:Entry[],check:boolean) {
    const next=new Set(selected)
    for(const e of items)if(check)next.add(e.item.id);else next.delete(e.item.id)
    select(next);ask(false)
  }
  // Invoke the picker during the click. Do not commit a partial download if
  // a later receipt or authenticated chunk fails, or the wallet closes.
  async function saveStream(name:string,bytes:number,type:string,chunks:AsyncIterable<Uint8Array<ArrayBuffer>>) {
    const browser=window as PickerWindow
    const handle=bytes>=512*1024*1024&&browser.showSaveFilePicker
      ?await browser.showSaveFilePicker({suggestedName:name}):undefined
    const writer=await handle?.createWritable()
    const parts:Blob[]=[]
    try {
      for await (const chunk of chunks) {
        if(!active.current||wallet?.locked)throw new DOMException('Wallet closed.','AbortError')
        if(writer)await writer.write(chunk)
        else parts.push(new Blob([chunk])) // Snapshot before the next read wipes the bytes.
      }
      if(!active.current||wallet?.locked)throw new DOMException('Wallet closed.','AbortError')
      if(writer)await writer.close()
      else save(name,new Blob(parts,{type}))
    } catch(error) {
      await writer?.abort().catch(()=>{})
      throw error
    }
  }
  async function download() {
    if(!data||!chosen.length)return
    const drive=data
    async function* archive(key:CryptoKey) {
      let index=0
      for await(const file of streamFiles(key,drive,chosen)) {
        say('Decrypting '+(++index)+' of '+chosen.length+' on this device…')
        yield file
      }
    }
    async function* content() {
      const key=await fileKey()
      if(chosen.length===1)yield* downloadChunks(key,drive,chosen[0])
      else yield* zipChunks(archive(key))
    }
    say('Checking download receipts…')
    const entry=chosen[0]
    const single=chosen.length===1
    const name=single?downloadName(entry.name)+(entry.kind==='note'?'.txt':''):'Zweb files.zip'
    await saveStream(name,chosen.reduce((bytes,file)=>bytes+file.size,0),
      single?'application/octet-stream':'application/zip',content())
    say('Downloaded '+count(chosen.length)+'. These copies are unencrypted.')
  }
  async function remove() {
    if(!data)return
    const ids=deletionIds(chosen)
    const verify=async()=>{
      // Start at the pre-delete cursor on every retry to verify all tombstones.
      const after=await refresh(ids,data)
      if(!active.current||job.current?.controller.signal.aborted)return
      if(!after||ids.some(id=>after.records.has(id)))throw Error('Could not verify every deletion receipt. Sync records and check your file list.')
      select(new Set());say('Deleted '+count(chosen.length)+'.')
    }
    if(source||ids.length>maxRecords) {
      await start('delete',signal=>prepareDelete(data.scope,ids,say,signal,source),verify)
    } else {
      try {await batch(data.scope,{delete:ids})}
      catch(error){if(active.current)await refresh();throw error}
      if(active.current)await verify()
    }
  }
  async function view(entry:Entry) {
    if(!data)return
    const text=await (await downloadFile(await fileKey(),data,entry)).text()
    if(!document.hidden&&active.current&&!wallet?.locked)show({id:entry.item.id,text})
  }
  return <div className="stack z-storage">
    <div className="page-head">
      <div><div className="eyebrow">{wallet?'Personal wallet':'My workspace'}</div><h1>Encrypted storage</h1></div>
      <button className="btn" disabled={syncing||provider.busy||busy||stopping} onClick={()=>load()}><RefreshCw size={16}/>{syncing||provider.busy?'Syncing…':'Sync records'}</button>
    </div>
    {wallet&&<p role={provider.error?'alert':'status'} aria-label="Provider sync" data-syncing={provider.busy}
      data-pending={!provider.busy&&!provider.error&&replicaStatus(wallet).pending}>
      {provider.message} <a href="#/network">Manage providers</a>
    </p>}
    {network&&<p role="alert">{network} <a href="#/security">{wallet?'Wallet security':'Workspace security'}</a></p>}
    {data&&<>
      <section className={'card stack z-drive'+(dragging?' is-dragging':'')} onDragOver={e=>{
        if(e.dataTransfer.types.includes('Files')){e.preventDefault();e.dataTransfer.dropEffect=cannotAdd?'none':'copy';drag(!cannotAdd)}
      }} onDragLeave={e=>{if(!e.currentTarget.contains(e.relatedTarget as Node|null))drag(false)}} onDrop={drop}>
        <Usage data={data}/>
        {mayAdd?<div className="z-drive-drop">
          <CloudUpload size={32} strokeWidth={1.6}/>
          <div><h2>{dragging?'Drop to encrypt':<><span className="z-drive-desktop">Drop files or folders here</span><span className="z-drive-touch">Choose files or folders</span></>}</h2>
            <p>Approve the whole selection once. Large files are stored in encrypted chunks.
              {wallet&&!!wallet.authority.events.at(-1)?.body.services.length&&' Your providers receive encrypted copies.'}</p></div>
          <div className="row">
            <input type="file" multiple hidden id="drive-files" ref={picker} aria-label="Choose files" disabled={cannotAdd} onChange={choose}/>
            <input type="file" multiple hidden id="drive-folder" ref={el=>{folder.current=el;el?.setAttribute('webkitdirectory','')}} aria-label="Choose folder" disabled={cannotAdd} onChange={choose}/>
            <button className="btn primary" disabled={cannotAdd} onClick={()=>picker.current?.click()}><Upload size={16}/>Add files</button>
            <button className="btn" disabled={cannotAdd} onClick={()=>folder.current?.click()}><FolderOpen size={16}/>Add folder</button>
            <button className="btn" disabled={cannotAdd||draft} onClick={()=>compose(true)}><NotebookPen size={16}/>New note</button>
          </div>
        </div>:<p>This device can read files. Use a device with write permission to add files or notes.</p>}
        {mayAdd&&!mayDelete&&<p>This device can add files and notes. Deleting them requires separate permission.</p>}
        {full&&<p role="alert">You’ve used your available storage. Update your storage plan or delete items to upload more.</p>}
        <div className="z-drive-trust">
          <LockKeyhole size={16}/>
          {wallet?<p>Your wallet encrypts names and contents here. Providers can see sizes and activity.
            {' '}<a href="#/security">Link a second device</a> and verify a synced copy before clearing this device.</p>:
            <p>This browser encrypts names and contents here. Your node sees sizes and activity.
              {' '}<a href="#/security">Back up your workspace keys</a> before clearing browser data or changing devices.</p>}
        </div>
        {draft&&<NewNote save={file=>void run(()=>upload([{file,path:file.name,kind:'note'}],true))}
          disabled={cannotAdd} close={()=>compose(false)}/>}
        {notice&&<p role="status">{!busy&&!stopping&&<CheckCircle2 size={16}/>} {notice}</p>}
        {error&&<p role="alert">{error}</p>}
        {task&&<div className="row">
          {!busy&&!stopping&&task.resume&&<button className="btn" onClick={()=>task.resume&&run(task.resume)}>Retry {task.action}</button>}
          <button className="btn" disabled={stopping} onClick={()=>cancel(task)}>Cancel {task.action}</button>
          <small>Keep this page open until the transfer finishes.</small>
        </div>}
      </section>
      {data.warning&&<p role="alert">{data.warning}</p>}
      <section className="card stack z-drive-list" aria-label="Files and notes">
        <div className="page-head">
          <h2>Files and notes <span>{entries.length}</span></h2>
          {!!entries.length&&<label className="z-drive-search"><Search size={16}/><input type="search" aria-label="Search files and notes" autoComplete="off" spellCheck={false}
            placeholder={wallet?'Search this wallet':'Search this workspace'} value={query} disabled={busy||!!task} onChange={e=>{search(e.target.value);showMore(pageSize);select(new Set());ask(false);closeNote()}}/></label>}
        </div>
        {!entries.length?<p>Your encrypted files and notes will appear here.</p>:!visible.length?<p>No matching names.</p>:<>
          <div className="page-head z-drive-actions">
            <label><input type="checkbox" aria-label="Select all" checked={all} disabled={busy||!!task}
              ref={e=>{if(e)e.indeterminate=!!chosen.length&&!all}} onChange={e=>toggle(visible,e.currentTarget.checked)}/>
              {chosen.length?chosen.length+' selected':visible.length>shown?'Select all '+visible.length:'Select all'}</label>
            <div className="row">
              <button className="btn small" disabled={locked||!chosen.length} onClick={()=>run(download)}><Download size={15}/>Download</button>
              {mayDelete&&<button className="btn small danger" disabled={locked||!chosen.length} onClick={()=>ask(true)}><Trash2 size={15}/>Delete</button>}
            </div>
          </div>
          {mayDelete&&confirm&&<div className="stack z-drive-confirm">
            <p>Delete {count(chosen.length)} from {wallet?'this device and its synced replicas':'this node'}? This cannot be undone. Signed deletion receipts remain in the log.</p>
            <div className="row">
              <button className="btn danger" disabled={locked} onClick={()=>run(remove)}>Confirm delete</button>
              <button className="btn" disabled={busy} onClick={()=>ask(false)}>Cancel</button>
            </div>
          </div>}
          <div>{visible.slice(0,shown).map(entry=>{
            const {item,path,kind}=entry
            const id=item.id
            const Icon=kind==='note'?NotebookPen:FileText
            return <article className="z-drive-row" key={id}>
              <div className="z-drive-line">
                <input type="checkbox" disabled={busy||!!task} aria-label={'Select '+path} checked={selected.has(id)} onChange={e=>toggle([entry],e.currentTarget.checked)}/>
                <span className="z-drive-icon"><Icon size={17}/></span>
                <div className="z-drive-name">
                  {kind==='note'?<button disabled={locked} onClick={()=>run(()=>view(entry))}>{path}</button>:<b>{path}</b>}
                  <small>{kind==='note'?'Note · ':''}{size(entry.size)} · {new Date(item.createdAt).toLocaleString()}</small>
                </div>
              </div>
              {note?.id===id&&<OpenNote text={note.text} close={closeNote}/>}
              <details><summary aria-label={'Details for '+path}>Details</summary>
                <code>{id}</code>
                <div className="row">
                  <button className="btn small" onClick={()=>saveJSON(id.slice(7)+'.receipt.json',item.receipt)}>Export receipt</button>
                  {entry.chunks.length>0&&<button className="btn small" disabled={locked}
                    onClick={()=>run(()=>saveStream(id.slice(7)+'.receipts.json',(1+entry.chunks.length+entry.indexes.length)*8192,
                      'application/json',receipts(data,entry)))}>Export all receipts</button>}
                  <button className="btn small" disabled={locked} onClick={()=>run(()=>saveStream(id.slice(7)+'.encrypted.json',
                    entry.size*4/3,'application/json',encryptedChunks(data,entry)))}>Export ciphertext</button>
                </div>
              </details>
            </article>
          })}</div>
          {visible.length>shown&&<button className="btn" onClick={()=>showMore(shown+pageSize)}>Show more · {shown} of {visible.length}</button>}
        </>}
      </section>
      <details className="card"><summary><ShieldCheck size={16}/> Storage signing key</summary>
        <p>{wallet?'This wallet signs local receipts for this origin. Providers sign their own receipts with separate keys.':
          'This browser remembers the first key it sees for this workspace. Compare the fingerprint with your node before relying on its receipts.'}</p>
        <code>{fingerprint(data.scope.publicKeyJwk)}</code>
      </details>
      {/* Replica sync authenticates drive manifests with the wallet file key.
          Store standalone sealed packages as encrypted files in local wallets. */}
      {!wallet&&<SealedFiles scope={data.scope} records={data.packages} disabled={locked} full={full} refresh={load}
        read={(item:RecordItem)=>readRecord(data.scope,item)} save={save}/>}
    </>}
  </div>
}
