import {useState} from 'react'
import {ArrowDownToLine, Check, ChevronRight, Copy, FileSearch, Fingerprint, Search, ShieldCheck, ShieldAlert, X} from 'lucide-react'
import {replay} from '../../../packages/kernel/live.ts'
import {hash, verify} from '../../../packages/kernel/index.ts'
import './evidence.css'

type Command={type:string,action?:string,caseId?:string}
type SignedEntry={
  digest:string,signature:string,
  body:{id:string,actor:string,seq:number,time:string,command:Command,previous:string|null,stateDigest:string}
}
type WorkspaceBook={realm:string,publicKey:unknown,head:string,events:SignedEntry[]}
type Verification={valid:true,count:number,head:string}|{valid:false,error:string}
type Props={
  book:WorkspaceBook,state:{actors:{id:string,name:string}[]},
  navigate:(route:string,id?:string)=>void
}

function Field({title, value}: {title: string, value: string}) {
  const [message, setMessage] = useState('')
  async function copy(){
    try {
      await navigator.clipboard.writeText(value)
      setMessage('Copied')
    } catch { setMessage('Select the value to copy it manually') }
    setTimeout(()=>setMessage(''), 2200)
  }
  return <div className="ev-field">
    <div className="row"><strong>{title}</strong>
      {value && <button type="button" aria-label={'Copy '+title} onClick={copy}>
        {message==='Copied'?<Check size={14}/>:<Copy size={14}/>}<span role="status">{message}</span>
      </button>}
    </div>
    <code>{value || 'Genesis event'}</code>
  </div>
}

function FileCheck({close}: {close:()=>void}){
  const [pin,setPin] = useState('')
  const [receipt,setReceipt] = useState('')
  const [file,setFile] = useState<File>()
  const [result,setResult] = useState<(Verification & {fingerprint:string})|{valid:false,error:string}>()
  const [busy,setBusy] = useState(false)
  async function inspect(e:React.FormEvent<HTMLFormElement>){
    e.preventDefault()
    if (!file) return
    setBusy(true)
    try {
      if(file.size>10*1024*1024) throw Error('For exports over 10 MB use the command line verifier.')
      const source=JSON.parse(await file.text())
      if(!source?.publicKey || !Array.isArray(source.events)) throw Error('Select a workspace export.')
      if(source.events.length>5000) throw Error('For histories over 5,000 events use the command line verifier.')
      const fingerprint=hash(source.publicKey)
      const verdict=verify(source,pin.trim()||fingerprint,receipt.trim()||undefined)
      setResult({...verdict,fingerprint})
    } catch(err) { setResult({valid:false,error:err instanceof Error? err.message : 'Unable to read export'}) }
    finally { setBusy(false) }
  }
  return <form className="card ev-panel stack" onSubmit={inspect} onChange={()=>setResult(undefined)}>
    <div className="ev-between"><h2>Check an exported history</h2><button type="button" className="btn small" onClick={close} aria-label="Close file checker"><X size={15}/></button></div>
    <div className="muted">Checks run in this browser. The file stays on this device and leaves your workspace unchanged. Obtain the signing fingerprint and expected head independently before relying on an export.</div>
    <fieldset disabled={busy}>
      <label>Workspace JSON<input required type="file" accept=".json,application/json" onChange={e=>setFile(e.target.files?.[0])}/></label>
      <label>Trusted key fingerprint<input placeholder="sha256:… (optional)" value={pin} onChange={e=>setPin(e.target.value)}/></label>
      <label>Expected head digest<input placeholder="sha256:… (optional)" value={receipt} onChange={e=>setReceipt(e.target.value)}/></label>
    </fieldset>
    <div><button type="submit" className="btn primary" disabled={!file||busy}><FileSearch size={16}/>{busy?'Checking…':'Verify file'}</button></div>
    {result && <div className={'ev-report '+(!result.valid?'ev-fail':!pin.trim()?'ev-caution':'')} role="status">
      {!result.valid? <><strong>Verification failed</strong> · {result.error}</>:<>
        <strong>{pin.trim()?'Signatures match the supplied key':'Internal consistency only · signer untrusted'}</strong> · {result.count} events
        <p>{receipt.trim()?'Head matches the supplied receipt.':'Without an expected head, an older signed export could pass.'}</p>
        <Field title="File key fingerprint" value={result.fingerprint}/>
        <Field title="File head digest" value={result.head}/>
      </>}
    </div>}
  </form>
}

function download(book:{realm:string,events:unknown[]}){
  const url=URL.createObjectURL(new Blob([JSON.stringify(book,null,2)],{type:'application/json'}))
  const link=document.createElement('a')
  link.href=url
  link.download='workspace-'+book.realm+'-'+book.events.length+'.json'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

function label(cmd:Command){
  return [cmd.type,cmd.action].filter(Boolean).join(' · ')
}
export default function Evidence({book,state,navigate}:Props){
  const [query,setQuery]=useState('')
  const [showFile,setShowFile]=useState(false)
  const [check,setCheck]=useState<{book:WorkspaceBook,result:Verification}>()
  const pin=hash(book.publicKey)
  const verdict=check?.book===book?check.result:null
  const name=(id:string)=>state.actors.find(a=>a.id===id)?.name??(id==='system'?'Workspace':id)
  const rows=[...book.events].reverse().filter(({body:b,digest})=>
    [b.seq,b.actor,name(b.actor),b.id,label(b.command),b.command.caseId,digest].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  const seq=Number(window.location.hash.split('/')[2])
  const current=rows.find(({body:b})=>b.seq===seq)??rows[0]
  return <section className="ev-root stack">
    <div className="page-head">
      <h1>Evidence</h1>
      <div className="row">
        <button className="btn" aria-expanded={showFile} onClick={()=>setShowFile(!showFile)}><FileSearch size={16}/>Check file</button>
        <button className="btn primary" onClick={()=>download(book)}><ArrowDownToLine size={16}/>Export JSON</button>
      </div>
    </div>
    {showFile && <FileCheck close={()=>setShowFile(false)}/>}
    <div className="card ev-panel stack">
      <div className="ev-between">
        <h2><Fingerprint size={21}/>Workspace signature</h2>
        <button className="btn small" onClick={()=>setCheck({book,result:replay(book,pin)})}><ShieldCheck size={16}/>Verify history</button>
      </div>
      <div className="ev-keys">
        <Field title="Signing key fingerprint" value={pin}/>
        <Field title="Head digest" value={book.head}/>
      </div>
      <div className="muted">Each event includes an actor assertion and a service signature. Use the approval verifier to check passkey and device signatures separately. Exports include the full workspace in plain text. Share only with authorized reviewers.</div>
      {verdict && <div className={'ev-report row '+(verdict.valid?'':'ev-fail')} role="status">
        {verdict.valid?<><ShieldCheck size={18}/>{verdict.count} signed events replayed. Each state matches the local evaluator and the seal matches the workspace key.</>:<><ShieldAlert size={18}/>{verdict.error}</>}
      </div>}
    </div>
    <div className="ev-split">
      <div className="card">
        <div className="ev-panel">
          <div className="ev-between"><h2>Event history</h2><span className="badge">{rows.length} events</span></div>
          <div className="ev-find"><Search size={16}/><input type="search" aria-label="Search events" placeholder="Actor, command, case or digest" value={query} onChange={e=>setQuery(e.target.value)}/></div>
        </div>
        <div className="ev-list">
          {rows.map(({body:b,digest})=><button key={digest} aria-pressed={b.seq===current?.body.seq} onClick={()=>navigate('evidence',String(b.seq))}>
            <span className="ev-seq">#{b.seq}</span>
            <span><strong>{label(b.command)}</strong>
              <small>{[name(b.actor),b.command.caseId].filter(Boolean).join(' · ')}</small>
            </span><ChevronRight size={16}/>
          </button>)}
          {!rows.length && <p className="ev-panel muted">No matching events.</p>}
        </div>
      </div>
      {current && <article className="card ev-panel stack" key={current.digest}>
        <div className="ev-between"><h2>Event #{current.body.seq}</h2><span className="muted">{current.body.time}</span></div>
        <div><strong>{name(current.body.actor)}</strong> · {label(current.body.command)}</div>
        <pre>{JSON.stringify(current.body.command,null,2)}</pre>
        <Field title="Event digest" value={current.digest}/>
        <Field title="Previous event digest" value={current.body.previous??''}/>
        <Field title="State digest" value={current.body.stateDigest}/>
        <Field title="ML-DSA-65 signature" value={current.signature}/>
        <Field title="Request ID" value={current.body.id}/>
      </article>}
    </div>
  </section>
}
