import {useCallback,useEffect,useRef,useState,type ChangeEvent,type DragEvent} from 'react'
import {CheckCircle2,CloudUpload,Download,FileText,FolderOpen,HardDrive,LockKeyhole,NotebookPen,RefreshCw,Search,ShieldCheck,Trash2,Upload} from 'lucide-react'
import {fingerprint,type RecordItem} from '../../../packages/dwn/index.ts'
import SealedFiles from './SealedFiles'
import {NewNote,OpenNote} from './ClientVault'
import {storageKey} from './device-keys'
import {downloadName,droppedFiles,encryptedGroups,pickedFiles,zip,type Source} from './drive-files'
import {batch,deletionGroups,downloadFile,downloadFiles,encryptedBackup,readRecord,syncDrive,type Drive,type Entry} from './drive-sync'
import {errorMessage} from './errors'
import './storage.css'

function size(n:number) {
  const unit=n>=1073741824?3:n>=1048576?2:n>=1024?1:0
  return Number((n/1024**unit).toFixed(2))+' '+['B','KiB','MiB','GiB'][unit]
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
function Usage({data}:{data:Drive}) {
  const hosted=data.storageMode==='hosted'&&data.quotaBytes!==null
  return <div className="z-drive-usage">
    <div className="page-head">
      <span className="row"><HardDrive size={16}/>{hosted?'Hosted':'Self-hosted'} · {size(data.usedBytes)}{hosted&&' of '+size(data.quotaBytes!)} used</span>
      {hosted&&<a href="#/lease">Storage plan</a>}
    </div>
    {hosted&&<progress aria-label="Storage used" max={Math.max(1,data.quotaBytes!)} value={data.usedBytes}/>}
  </div>
}
function count(n:number,noun='item') {return n+' '+noun+(n===1?'':'s')}

export default function Storage({user}:{user:{id:string}}) {
  return <WalletDrive key={user.id} account={user.id}/>
}

function WalletDrive({account}:{account:string}) {
  const [data,set]=useState<Drive>()
  const [busy,pending]=useState(false)
  const [error,report]=useState('')
  const [network,warn]=useState('')
  const [notice,say]=useState('')
  const [syncing,sync]=useState(false)
  const [dragging,drag]=useState(false)
  const [query,search]=useState('')
  const [selected,select]=useState(new Set<string>())
  const [confirm,ask]=useState(false)
  const [draft,compose]=useState(false)
  const [note,show]=useState<{id:string,text:string}>()
  const closeNote=useCallback(()=>show(undefined),[])
  const active=useRef(true),working=useRef(false),epoch=useRef(0),syncActive=useRef(false)
  const current=useRef<Drive|undefined>(undefined)
  const picker=useRef<HTMLInputElement>(null),folder=useRef<HTMLInputElement>(null)
  const retry=useRef<(()=>Promise<void>)|undefined>(undefined)

  async function refresh() {
    const generation=++epoch.current
    syncActive.current=true;sync(true)
    try {
      const next=await syncDrive(account,await storageKey(account),current.current)
      if(generation!==epoch.current)return
      current.current=next
      set(next);warn('')
      select(prior=>new Set([...prior].filter(id=>next.files.has(id))))
      show(prior=>prior&&next.files.has(prior.id)?prior:undefined)
    } catch(e) {
      if(generation===epoch.current){warn(errorMessage(e));closeNote()}
    } finally {
      if(generation===epoch.current){syncActive.current=false;sync(false)}
    }
  }
  useEffect(()=>{
    active.current=true
    void refresh()
    const timer=setInterval(()=>{if(!document.hidden&&!syncActive.current&&!working.current)void refresh()},30000)
    return ()=>{active.current=false;clearInterval(timer);epoch.current++}
  },[account])

  async function run(fn:()=>Promise<void>) {
    if(working.current||!active.current)return
    working.current=true
    pending(true);report('');say('');ask(false)
    try {await fn()} catch(e) {say('');report(errorMessage(e))}
    finally {working.current=false;pending(false)}
  }

  async function upload(sources:Promise<Source[]>,isNote=false) {
    if(!data)return
    const scope=data.scope
    const files=await sources
    const groups=encryptedGroups(await storageKey(account),account,files)
    let done=0
    // Reuse exactly the same ciphertext if a reply gets lost after the node
    // commits. Do not repeat successful groups or re-encrypt committed files.
    async function send(write:string[],n:number) {
      try {
        say('Approve '+count(n,isNote?'note':'file')+' in your wallet…')
        await batch(scope,{write})
        retry.current=undefined
        done+=n
      } catch(e) {
        retry.current=async()=>{await send(write,n);await continueUpload()}
        if(active.current)await refresh()
        throw Error((done?count(done,'file')+' confirmed. ':'')+errorMessage(e))
      }
    }
    async function continueUpload() {
      while(active.current) {
        say('Encrypting on this device… '+done+' of '+files.length+' complete')
        const next=await groups.next()
        if(next.done)break
        if(!active.current)return
        await send(next.value.write,next.value.count)
      }
      if(!active.current)return
      if(isNote)compose(false)
      search('')
      await refresh()
      say(isNote?'Note saved.':'Stored '+count(done,'file')+'.')
    }
    await continueUpload()
  }
  function choose(e:ChangeEvent<HTMLInputElement>) {
    const input=e.currentTarget
    const files=input.files&&pickedFiles(input.files)
    input.value=''
    if(files?.length)void run(()=>upload(Promise.resolve(files)))
  }
  const full=!!data&&data.storageMode==='hosted'&&data.quotaBytes!==null&&data.usedBytes>=data.quotaBytes
  const locked=busy||!!network
  const cannotAdd=locked||full||!!retry.current
  function drop(event:DragEvent) {
    event.preventDefault();drag(false)
    if(!cannotAdd)void run(()=>upload(droppedFiles(event.dataTransfer)))
  }
  const entries=Array.from(data?.files.values()??[]).sort((a,b)=>b.item.seq-a.item.seq)
  const visible=entries.filter(e=>e.path.toLowerCase().includes(query.trim().toLowerCase()))
  const chosen=visible.filter(e=>selected.has(e.item.id))
  const all=visible.length>0&&chosen.length===visible.length
  function toggle(items:Entry[],check:boolean) {
    const next=new Set(selected)
    for(const e of items)if(check)next.add(e.item.id);else next.delete(e.item.id)
    select(next);ask(false)
  }
  async function download() {
    if(!data||!chosen.length)return
    if(chosen.reduce((bytes,file)=>bytes+file.size,0)>0xffffffff)
      throw Error('This selection is too large for a ZIP download. Choose fewer files.')
    const key=await storageKey(account)
    const drive=data
    async function* files() {
      let index=0
      for await(const file of downloadFiles(key,drive,chosen)) {
        if(!active.current)return
        say('Decrypting '+(++index)+' of '+chosen.length+' on this device…')
        yield file
      }
    }
    say('Checking download receipts…')
    if(chosen.length===1) {
      const entry=chosen[0]
      const blob=await downloadFile(key,drive,entry)
      if(active.current)save(downloadName(entry.name)+(entry.kind==='note'?'.txt':''),blob)
    } else {
      const bundle=await zip(files())
      if(active.current)save('Zweb files.zip',bundle)
    }
    say('Downloaded '+count(chosen.length)+'. These copies are unencrypted.')
  }
  async function remove() {
    if(!data)return
    try {
      for(const ids of deletionGroups(chosen)) {
        if(!active.current)return
        await batch(data.scope,{delete:ids})
      }
      select(new Set());say('Deleted '+count(chosen.length)+'.')
    } finally {if(active.current)await refresh()}
  }
  async function view(entry:Entry) {
    if(!data)return
    const text=await (await downloadFile(await storageKey(account),data,entry)).text()
    if(!document.hidden&&active.current)show({id:entry.item.id,text})
  }
  return <div className="stack z-storage">
    <div className="page-head">
      <div><div className="eyebrow">Personal wallet</div><h1>Encrypted storage</h1></div>
      <button className="btn" disabled={syncing||busy} onClick={refresh}><RefreshCw size={16}/>{syncing?'Syncing…':'Sync records'}</button>
    </div>
    {network&&<p role="alert">{network} <a href="#/security">Wallet security</a></p>}
    {data&&<>
      <section className={'card stack z-drive'+(dragging?' is-dragging':'')} onDragOver={e=>{
        if(e.dataTransfer.types.includes('Files')){e.preventDefault();e.dataTransfer.dropEffect=cannotAdd?'none':'copy';drag(!cannotAdd)}
      }} onDragLeave={e=>{if(!e.currentTarget.contains(e.relatedTarget as Node|null))drag(false)}} onDrop={drop}>
        <Usage data={data}/>
        <div className="z-drive-drop">
          <CloudUpload size={32} strokeWidth={1.6}/>
          <div><h2>{dragging?'Drop to encrypt':<><span className="z-drive-desktop">Drop files or folders here</span><span className="z-drive-touch">Choose files or folders</span></>}</h2>
            <p>Up to 31 MiB per file. Large selections may need several approvals.</p></div>
          <div className="row">
            <input type="file" multiple hidden id="drive-files" ref={picker} aria-label="Choose files" disabled={cannotAdd} onChange={choose}/>
            <input type="file" multiple hidden id="drive-folder" ref={el=>{folder.current=el;el?.setAttribute('webkitdirectory','')}} aria-label="Choose folder" disabled={cannotAdd} onChange={choose}/>
            <button className="btn primary" disabled={cannotAdd} onClick={()=>picker.current?.click()}><Upload size={16}/>Add files</button>
            <button className="btn" disabled={cannotAdd} onClick={()=>folder.current?.click()}><FolderOpen size={16}/>Add folder</button>
            <button className="btn" disabled={cannotAdd||draft} onClick={()=>compose(true)}><NotebookPen size={16}/>New note</button>
          </div>
        </div>
        {full&&<p role="alert">You’ve used your available storage. Update your storage plan or delete items to upload more.</p>}
        <div className="z-drive-trust">
          <LockKeyhole size={16}/>
          <p>Your wallet encrypts names and contents here. Your node sees sizes and activity.
            {' '}<a href="#/security">Back up your wallet</a> before clearing browser data or changing devices.</p>
        </div>
        {draft&&<NewNote save={file=>void run(()=>upload(Promise.resolve([{file,path:file.name,kind:'note'}]),true))}
          disabled={cannotAdd} close={()=>compose(false)}/>}
        {notice&&<p role="status">{!busy&&<CheckCircle2 size={16}/>} {notice}</p>}
        {error&&<p role="alert">{error}</p>}
        {retry.current&&<div className="row">
          <button className="btn" disabled={locked} onClick={()=>{if(retry.current)void run(retry.current)}}>Retry upload</button>
          <button className="btn" disabled={busy} onClick={()=>{retry.current=undefined;report('');say('Upload stopped. Check the file list for completed uploads.')}}>Stop upload</button>
        </div>}
      </section>
      {data.warning&&<p role="alert">{data.warning}</p>}
      <section className="card stack z-drive-list" aria-label="Files and notes">
        <div className="page-head">
          <h2>Files and notes <span>{entries.length}</span></h2>
          {!!entries.length&&<label className="z-drive-search"><Search size={16}/><input type="search" aria-label="Search files and notes" autoComplete="off" spellCheck={false}
            placeholder="Search this wallet" value={query} disabled={busy} onChange={e=>{search(e.target.value);select(new Set());ask(false);closeNote()}}/></label>}
        </div>
        {!entries.length?<p>Your encrypted files and notes will appear here.</p>:!visible.length?<p>No matching names.</p>:<>
          <div className="page-head z-drive-actions">
            <label><input type="checkbox" aria-label="Select all" checked={all} disabled={busy}
              ref={e=>{if(e)e.indeterminate=!!chosen.length&&!all}} onChange={e=>toggle(visible,e.currentTarget.checked)}/>
              {chosen.length?chosen.length+' selected':'Select all'}</label>
            <div className="row">
              <button className="btn small" disabled={locked||!chosen.length} onClick={()=>run(download)}><Download size={15}/>Download</button>
              <button className="btn small danger" disabled={locked||!chosen.length} onClick={()=>ask(true)}><Trash2 size={15}/>Delete</button>
            </div>
          </div>
          {confirm&&<div className="stack z-drive-confirm">
            <p>Delete {count(chosen.length)} from this node? This cannot be undone. Signed deletion receipts remain in the log.</p>
            <div className="row">
              <button className="btn danger" disabled={locked} onClick={()=>run(remove)}>Confirm delete</button>
              <button className="btn" disabled={busy} onClick={()=>ask(false)}>Cancel</button>
            </div>
          </div>}
          <div>{visible.map(entry=>{
            const {item,path,kind}=entry
            const id=item.id
            const Icon=kind==='note'?NotebookPen:FileText
            return <article className="z-drive-row" key={id}>
              <div className="z-drive-line">
                <input type="checkbox" disabled={busy} aria-label={'Select '+path} checked={selected.has(id)} onChange={e=>toggle([entry],e.currentTarget.checked)}/>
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
                  {entry.chunks.length>0&&<button className="btn small" disabled={entry.chunks.some(id=>!data.records.has(id))}
                    onClick={()=>saveJSON(id.slice(7)+'.receipts.json',[item.receipt,...entry.chunks.map(id=>data.records.get(id)?.receipt)])}>Export all receipts</button>}
                  <button className="btn small" disabled={locked} onClick={()=>run(async()=>{
                    const result=await encryptedBackup(data,entry)
                    if(active.current)saveJSON(id.slice(7)+'.encrypted.json',result)
                  })}>Export ciphertext</button>
                </div>
              </details>
            </article>
          })}</div>
        </>}
      </section>
      <details className="card"><summary><ShieldCheck size={16}/> Storage signing key</summary>
        <p>This browser remembers the first key it sees for this wallet. Compare the fingerprint with your node before relying on its receipts.</p>
        <code>{fingerprint(data.scope.publicKeyJwk)}</code>
      </details>
      <SealedFiles scope={data.scope} records={data.packages} disabled={locked} full={full} refresh={refresh}
        read={(item:RecordItem)=>readRecord(data.scope,item)} save={save}/>
    </>}
  </div>
}
