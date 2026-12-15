import {useState} from 'react'
import {ArrowRight, CheckCircle2, Circle, Download, FolderSync, ShieldCheck, Upload} from 'lucide-react'
import {hash,verify} from '../../../packages/kernel/index.ts'
import {sourceBody} from '../../../packages/adoption/live.ts'
import {roleFor, sample, type Batch, type Adoption as TransferState} from '../../../packages/adoption/index.ts'
import './adoption.css'

type Principal={id:string,name:string,controller:string,kind:string,roles:string[]}
type Journal={
  head:string,publicKey:JsonWebKey,keyHistory?:unknown[],
  events:{body:unknown,signature:string}[],state:{adoption:TransferState}
}
type Props={
  state:{realm:string,actor:Principal,actors:Principal[],now:string,live:boolean,adoption:TransferState},
  book:Journal,
  send:(cmd:{type:string,[key:string]:unknown})=>Promise<unknown>,
  navigate:(page:string,id:string)=>void
}
type Archive={profile:string,iterations:number,algorithm:string,salt:string,iv:string,ciphertext:string}
const money=(c:number)=>new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'}).format(c/100)
const date=(s:string)=>new Date(s).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})
const safe=(e:unknown)=>e instanceof Error?e.message:String(e)
const encode=(x:ArrayBuffer | Uint8Array)=> {
  const bytes=new Uint8Array(x)
  let s=''
  for(const n of bytes) s+=String.fromCharCode(n)
  return btoa(s)
}

async function exportReview(batch:Batch|{source:string,book:Journal},password:string) {
  if(!crypto.subtle) throw Error('Use localhost or HTTPS for encrypted exports.')
  if(password.length<12) throw Error('Use a passphrase of at least 12 characters.')
  const codec=new TextEncoder(), salt=crypto.getRandomValues(new Uint8Array(16)), iv=crypto.getRandomValues(new Uint8Array(12))
  const raw=await crypto.subtle.importKey('raw',codec.encode(password),'PBKDF2',false,['deriveKey'])
  const iterations=600000
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations},raw,{name:'AES-GCM',length:256},false,['encrypt'])
  const profile='handover-review/1'
  const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:codec.encode(profile)},key,codec.encode(JSON.stringify(batch)))
  const doc={profile,kdf:'PBKDF2-SHA-256',iterations,salt:encode(salt),algorithm:'AES-256-GCM',iv:encode(iv),ciphertext:encode(encrypted)}
  const url=URL.createObjectURL(new Blob([JSON.stringify(doc)],{type:'application/json'}))
  const a=document.createElement('a')
  a.href=url;a.download=batch.source+'-review.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

async function decrypt(doc:Archive|null,password:string):Promise<{book:Journal}>{
  if(!doc) throw Error('Select an encrypted handover.')
  if(doc.profile!=='handover-review/1'||doc.iterations!==600000||doc.algorithm!=='AES-256-GCM')throw Error('Unknown handover format.')
  const bytes=(s:string)=>Uint8Array.from(atob(s),c=>c.charCodeAt(0))
  const enc=new TextEncoder()
  const raw=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey'])
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:bytes(doc.salt),iterations:doc.iterations},raw,{name:'AES-GCM',length:256},false,['decrypt'])
  const data=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(doc.iv),additionalData:enc.encode(doc.profile)},key,bytes(doc.ciphertext))
  return JSON.parse(new TextDecoder().decode(data))
}

export default function Adoption(props:Props) {
  if(!props.state.adoption)return <div className="stack"><h1>Handover</h1><p>This realm predates the transfer profile.</p></div>
  return <Transfer {...props}/>
}

function Transfer({state,send,navigate,book}:Props) {
  const {actors,actor,now,live}=state
  const {realm=state.realm,exit}=state.adoption
  const [destination,target]=useState('')
  const [sourcePin,pin]=useState('')
  const [receipt,setReceipt]=useState('')
  const [archive,loadArchive]=useState<Archive|null>(null)
  const [expectedHead,trustHead]=useState('')
  const [verified,inspect]=useState<Journal|null>(null)
  const batches=state.adoption.batches
  const [chosen,setChosen]=useState(()=>window.location.hash.split('/')[2]??'')
  const [showNew,setNew]=useState(!batches.length)
  const [input,setInput]=useState(()=>live?'':JSON.stringify(sample(now),null,2))
  const [reference,setReference]=useState('')
  const [pass,setPass]=useState('')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const selected=batches.find(x=>x.id===chosen) ?? batches.at(-1)
  const b=showNew?null:selected
  const [refs,setRefs]=useState<Record<string,string>>({})
  const name=(id:string)=>actors.find(a=>a.id===id)?.name??id
  async function doAction(action:()=>Promise<unknown>) {
    if(busy) return
    setBusy(true);setError('')
    try {await action()} catch(e) {setError(safe(e))} finally {setBusy(false)}
  }
  function run(action:string,args:Record<string,unknown>={}) {
    if(!b)throw Error('Select a source snapshot.')
    return send({type:'adopt.'+action,batchId:b.id,revision:b.revision,snapshotHash:b.snapshot,
      ...(b.admitted?{generation:b.admitted.writerGeneration}:{}),...args})
  }
  function switchOr(action:keyof typeof roleFor,label:string,callback:()=>Promise<unknown>,exclude:string[]=[]) {
    const eligible=actors.filter(a=>a.kind==='person' && a.roles.includes(roleFor[action]) && !exclude.includes(a.controller))
    if(eligible.some(a=>a.id===actor.id))
      return <button disabled={busy} className="btn primary" onClick={()=>doAction(callback)}>{label}</button>
    const next=eligible[0]
    if(live)return <span className="muted">Requires an independent {roleFor[action]}.</span>
    return next?<button disabled={busy} className="btn" onClick={()=>doAction(()=>send({type:'session.select',actorId:next.id}))}>Switch to {next.name} <ArrowRight size={14}/></button>
      :<span className="muted">No eligible {roleFor[action]}.</span>
  }
  const pending=b?.objects.filter(r=>r.obligation && !b.receipts.some(x=>x.key===r.key))??[]
  return <div className="adopt stack">
    <header className="page-head">
      <div><div className="eyebrow">Data continuity</div><h1>Handover</h1></div>
      {!!batches.length && <div className="row">
        <select aria-label="Source" value={chosen||selected?.id||''} onChange={e=>{setChosen(e.target.value);setNew(false);setError('');setPass('');setReference('');setRefs({})}}>
          {batches.map((x,i)=><option key={x.id} value={x.id}>{x.source} · {i+1}</option>)}
        </select>
        <button className="btn" onClick={()=>{setNew(!showNew);setPass('');setReference('');setRefs({});setError('')}}>{showNew?'Back':'New import'}</button>
      </div>}
    </header>
    {error&&<div role="alert" className="ad-error">{error}</div>}
    {live&&<section className="card stack">
      <h2>Writer authority · {exit?.status??'active'}</h2>
      <p>Receiving realm ID · <code>{realm}</code></p>
      {exit?<><p>Transfer to <code>{exit.destination}</code> · {exit.manifest.length} admitted sources</p>
        {exit.status==='paused'?<>
          <p>Edits are paused. Confirm all outstanding obligations, third-party holds, key records and deadlines with the recipient. A final seal permanently disables writes here.</p>
          {actor.roles.includes('owner')&&<button className="btn" disabled={busy} onClick={()=>doAction(()=>send({type:'adopt.cancel',proposal:exit.id}))}>Cancel pause</button>}
          {actor.roles.includes('reconciler')&&exit.controller!==actor.controller&&<button className="btn danger" disabled={busy} onClick={()=>{if(window.confirm('Permanently disable all journal writes to this realm?'))doAction(()=>send({type:'adopt.seal',destination:exit.destination,manifest:exit.manifest,proposal:exit.id}))}}>Sign final cutoff</button>}
        </>:<>
          <p>Final head · <code>{book.head}</code></p>
          <p>Issuer fingerprint · <code>{hash(book.publicKey)}</code></p>
          <p>Share the head and fingerprint separately. The encrypted journal includes all recorded member and case data. External files and provider access must be transferred separately.</p>
          <label>Transfer passphrase<input type="password" autoComplete="new-password" value={pass} onChange={e=>setPass(e.target.value)}/></label>
          <button className="btn primary" disabled={busy} onClick={()=>doAction(async()=>{await exportReview({source:realm,book},pass);setPass('')})}>Download encrypted exit journal</button>
        </>}
      </>:actor.roles.includes('owner')&&<details><summary>Transfer this organization to another realm</summary>
        <div className="stack"><p>The first signature pauses all journal changes. An independent reconciler must then sign the final cutoff. The receiver can admit active source batches for fresh review. Other records are archived only. Resolve provider access, external files, obligations and work before transferring.</p>
        <label>Receiving realm ID<input value={destination} onChange={e=>target(e.target.value.trim())}/></label>
        <button className="btn danger" disabled={!destination||busy} onClick={()=>doAction(()=>send({type:'adopt.exit',destination}))}>Sign and pause writes</button></div>
      </details>}
    </section>}
    {live&&exit?null:showNew?<div className="ad-grid">
      <section className="card stack"><h2>Stage a source snapshot</h2>
        {live?<><p>Stage an authorized snapshot for a published process. All members can read the journal. Omit credentials and private payloads.</p>
          <label>Independently verified source key fingerprint<input value={sourcePin} onChange={e=>{pin(e.target.value.trim());inspect(null)}} placeholder="sha256:…"/></label>
          <details><summary>Receive a sealed exit</summary><div className="stack">
            <label>Encrypted exit journal<input type="file" accept=".json" onChange={e=>{const file=e.target.files?.[0];inspect(null);loadArchive(null);if(file)doAction(async()=>{if(file.size>32*1024*1024)throw Error('Archive exceeds 32 MiB.');loadArchive(JSON.parse(await file.text()))})}}/></label>
            <label>Passphrase<input type="password" value={pass} autoComplete="off" onChange={e=>setPass(e.target.value)}/></label>
            <label>Independently verified final head<input value={expectedHead} onChange={e=>{trustHead(e.target.value.trim());inspect(null)}}/></label>
            <button disabled={!archive||!pass||!sourcePin||!expectedHead||busy} className="btn" onClick={()=>doAction(async()=>{
              const {book:src}=await decrypt(archive,pass)
              const report=verify(src,sourcePin,expectedHead)
              if(!report.valid||src.state.adoption?.exit?.destination!==realm||src.state.adoption.exit.status!=='sealed')throw Error(report.error||'No signed transfer to this realm.')
              setPass('');inspect(src)
            })}>Verify journal and preview sources</button>
            {verified&&<><p>Verified {verified.events.length} signed events. Active batches require a matching published definition here.</p>
              {verified.state.adoption.batches.filter(x=>x.status==='active').map(batch=><button key={batch.id} className="btn" disabled={busy} onClick={()=>doAction(async()=>{
                const final=verified.events.at(-1)
                if(!final)throw Error('No signed transfer event.')
                const {body,signature}=final
                await send({type:'adopt.receive',pin:sourcePin,head:expectedHead,batch,receipt:{body,signature,publicKey:verified.publicKey,keyHistory:verified.keyHistory}})
                inspect(null);setChosen('');setNew(false);pin('')
              })}>Stage {batch.source} · {batch.objects.length} records</button>)}</>}
          </div></details></>:<p>Use synthetic records only.</p>}
        <label className="ad-file"><Upload size={16}/> Open JSON
          <input type="file" accept=".json,application/json" onChange={e=>{
            const file=e.target.files?.[0]
            if(file) doAction(async()=>{if(file.size>128*1024)throw Error('Maximum file size is 128 KiB.');setInput(await file.text())})
          }}/>
        </label>
        <textarea aria-label="Snapshot JSON" rows={16} spellCheck={false} value={input} onChange={e=>setInput(e.target.value)}/>
        <div className="row">{!live&&<button className="btn" onClick={()=>setInput(JSON.stringify(sample(now,'district-'+(7+batches.length).toString().padStart(2,'0')),null,2))}>Load example</button>}
        {switchOr('stage','Stage snapshot',async()=>{
          await send({type:'adopt.stage',snapshot:JSON.parse(input),...(live?{sourcePin}:{})})
          setChosen('');setNew(false);pin('');setInput('')
        })}</div>
      </section>
      <aside className="card stack"><FolderSync size={31}/><h2>Transfer responsibility</h2>
        <p>The prior operator retains responsibility until a signed cutoff is verified and a separate publisher admits the batch.</p>
        {['An owner stages the extract for comparison.','An independent reconciler confirms the source stopped accepting edits.','A publisher accepts the exact snapshot.','Operators can open new review cases with fresh authority.'].map((label,i)=><div className="ad-step" key={i}><span>{i+1}</span>{label}</div>)}
        <small>The issuing operator must stop its own writes. Check source controls independently before signing.</small>
      </aside>
    </div>:b&&<>
      <section className="card stack">
        <div className="ad-between"><h2>{b.source}</h2><span className="badge">{b.status}</span></div>
        <div className="ad-stats">
          <div><small>Unique objects</small><strong>{b.objects.length}</strong></div>
          <div><small>Duplicates suppressed</small><strong>{b.deliveries.filter(d=>d.status==='duplicate').length}</strong></div>
          <div><small>Open obligations</small><strong>{money(pending.reduce((n,x)=>n+(x.obligation?.cents??0),0))}</strong></div>
        </div>
        <div className="ad-meta">Process · {b.process} &nbsp; / &nbsp; Cutoff · {date(b.cutoff)} &nbsp; / &nbsp; Staged by {name(b.staged.by)}</div>
        <details><summary>Source controls and digests</summary><p>Expected {b.controls.objects} objects and {money(b.controls.pendingCents)} pending at cutoff.</p><small>Source · {b.snapshot}<br/>Definition · {b.lock}</small>
          {b.deliveries.map((d,i)=><div key={i}>{d.key} · v{d.version} · {d.status}</div>)}</details>
      </section>
      <section className="card stack">
        <h2>{b.status==='active'?'Local review enabled':b.status==='discarded'?'Archived staging copy':'Check writer authority'}</h2>
        <div className="row">{([['Stage',b.staged],['Stop source',b.stopped],['Accept',b.admitted]] as const).map(([stage,entry])=><div key={stage} className="ad-step">{entry?<CheckCircle2 size={17}/>:<Circle size={17}/>} {entry?stage+' · '+name(entry.by):stage}</div>)}</div>
        {!!b.issues.length && <div className="ad-error">{b.issues.map((issue:string,i:number)=><div key={i}>{issue}</div>)}Review discrepancies with {name(b.staged.by)} before restaging.</div>}
        {b.status==='staged'&&<>
          {!b.issues.length&&<>
            <p>The previous writer remains responsible until its exact cutoff is confirmed. Confirm the same final source controls independently.</p>
            {live&&<>
              {!b.migrated&&<><p>Required signed body</p><pre>{JSON.stringify(sourceBody(b,realm),null,2)}</pre>
              <label>Signed source-stop JSON<textarea rows={5} value={receipt} onChange={e=>setReceipt(e.target.value)}/></label></>}
              <label>Confirm source fingerprint<input value={sourcePin} onChange={e=>pin(e.target.value.trim())}/></label>
            </>}
            <label>Source-stop receipt<input placeholder="Reference" value={reference} onChange={e=>setReference(e.target.value)}/></label>
            <div>{switchOr('stop','Confirm source stopped',()=>run('stop',{reference,cutoff:b.cutoff,...(live?{sourcePin,...(!b.migrated?{receipt:JSON.parse(receipt)}:{})}:{})}),[b.staged.controller])}</div>
          </>}
          {switchOr('discard','Discard staging copy',()=>run('discard'))}
        </>}
        {b.stopped&&<p>Source-stop receipt · {b.stopped.reference}</p>}
        {b.status==='fenced'&&b.stopped&&<div>{switchOr('admit','Accept handover',()=>run('admit',{stopId:b.stopped?.id}),[b.staged.controller,b.stopped.controller])}</div>}
      </section>
      {b.objects.map(r=>{
        const link=b.links.find(x=>x.key===r.key),receipt=b.receipts.find(x=>x.key===r.key)
        return <section key={r.key} className="card stack">
          <div className="ad-between"><h2>{r.title}</h2><span className="muted">{r.key} · v{r.version}</span></div>
          <div className="row">
            <span className="badge">Unverified history</span>
            {r.appeal&&<span className="badge">Appeal open</span>}
            {r.hold&&<span className="badge">Hold</span>}
            <span className={r.deadline<=now?'ad-error':'muted'}>{r.deadline<=now?'Overdue':'Due'} · {date(r.deadline)}</span>
          </div>
          <p>{r.history}</p>
          {r.obligation&&<div className="ad-step"><ShieldCheck size={16}/>{money(r.obligation.cents)} · {r.obligation.id} · {r.obligation.provider} · {receipt?receipt.outcome+' ('+receipt.reference+')':'Reconcile with provider'}</div>}
          {r.obligation&&!receipt&&b.admitted&&<>
            <label>Provider receipt<input value={refs[r.key]??''} onChange={e=>setRefs({...refs,[r.key]:e.target.value})} placeholder="Reference from provider"/></label>
            <div className="row">{(actor.kind==='person'&&actor.roles.includes(roleFor.settle)?['confirmed','cancelled']:['confirmed']).map(outcome=><div key={outcome}>{switchOr('settle','Record '+outcome,()=>run('settle',{key:r.key,provider:r.obligation?.provider,outcome,reference:refs[r.key]}))}</div>)}</div>
            <small>Record a prior outcome only. No payment will be sent.</small>
          </>}
          {link?<div><button className="btn" onClick={()=>navigate('cases',link.caseId)}>Open review <ArrowRight size={14}/></button></div>:b.admitted&&<div>{switchOr('open','Start fresh review',()=>run('open',{key:r.key}))}</div>}
        </section>
      })}
      <section className="card stack">
        <h2>Export review archive</h2>
        <p>Encrypted with a passphrase. Contains the selected snapshot, discrepancies, links and receipts. This file cannot authorize a transfer.</p>
        <label>Passphrase<input type="password" autoComplete="new-password" minLength={12} value={pass} onChange={e=>setPass(e.target.value)}/></label>
        <div><button className="btn" disabled={busy||!actor.roles.some((r:string)=>['owner','publisher','reconciler'].includes(r))} onClick={()=>doAction(async()=>{await exportReview(b,pass);setPass('')})}><Download size={15}/> Download encrypted copy</button></div>
      </section>
    </>}
  </div>
}
