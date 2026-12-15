import {useState} from 'react'
import {ArrowRight, CheckCircle2, Circle, Download, FolderSync, ShieldCheck, Upload} from 'lucide-react'
import {hash,verify} from '../../../packages/kernel/index.ts'
import {sourceBody} from '../../../packages/adoption/live.ts'
import {roleFor, sample, type Adoption as TransferState} from '../../../packages/adoption/index.ts'
import {archiveLimit,recipient,fingerprint,seal,open,type Archive} from '../../../packages/adoption/archive.ts'
import {withHandoverKey} from './device-keys'
import './adoption.css'

type Principal={id:string,name:string,controller:string,kind:string,roles:string[]}
type Journal={
  head:string,publicKey:JsonWebKey,keyHistory?:unknown[],
  events:{body:unknown,signature:string}[],state:{adoption:TransferState}
}
type Props={
  user:{id:string},
  state:{realm:string,actor:Principal,actors:Principal[],now:string,live:boolean,adoption:TransferState},
  book:Journal,
  send:(cmd:{type:string,[key:string]:unknown})=>Promise<unknown>,
  navigate:(page:string,id:string)=>void
}
const money=(c:number)=>new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'}).format(c/100)
const date=(s:string)=>new Date(s).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})
const safe=(e:unknown)=>e instanceof Error?e.message:String(e)
async function readArchive(file:File):Promise<Archive>{
  if(file.size>archiveLimit)throw Error('Archive exceeds 32 MiB.')
  return JSON.parse(await file.text())
}
function download(doc:Archive,name:string){
  const url=URL.createObjectURL(new Blob([JSON.stringify(doc)],{type:'application/json'}))
  const a=document.createElement('a')
  a.href=url;a.download=name+'.json';a.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

export default function Adoption(props:Props) {
  if(!props.state.adoption)return <div className="stack"><h1>Handover</h1><p>This realm predates the transfer profile.</p></div>
  return <Transfer {...props}/>
}

function Transfer({state,send,navigate,book,user}:Props) {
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
  const [code,setCode]=useState('')
  const [recipientPin,setRecipientPin]=useState('')
  const [myCode,setMyCode]=useState<{invite:string,pin:string}|null>(null)
  const [review,setReview]=useState('')
  const ownCode=()=>withHandoverKey(user.id,realm,seed=>recipient(seed,realm))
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
        <select aria-label="Source" value={chosen||selected?.id||''} onChange={e=>{setChosen(e.target.value);setNew(false);setError('');setReview('');setReference('');setRefs({})}}>
          {batches.map((x,i)=><option key={x.id} value={x.id}>{x.source} · {i+1}</option>)}
        </select>
        <button className="btn" onClick={()=>{setNew(!showNew);setReview('');setReference('');setRefs({});setError('')}}>{showNew?'Back':'New import'}</button>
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
          <label>Recipient code<textarea rows={3} spellCheck={false} disabled={busy} value={code} onChange={e=>{setCode(e.target.value.trim());setRecipientPin('')}}/></label>
          {recipientPin?<><p>Check this fingerprint with the recipient over a separate channel. Opening this copy requires the corresponding private key.</p>
            <code>{recipientPin}</code>
            <button className="btn primary" disabled={busy} onClick={()=>doAction(async()=>{
              download(await seal({source:realm,book},code,'exit',exit.destination),'encrypted-exit')
              setRecipientPin('');setCode('')
            })}>Confirm fingerprint and download encrypted journal</button>
          </>:<button className="btn" disabled={busy||!code} onClick={()=>doAction(async()=>setRecipientPin(await fingerprint(code)))}>Check recipient key</button>}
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
          <label>Independently verified source key fingerprint<input disabled={busy} value={sourcePin} onChange={e=>{pin(e.target.value.trim());inspect(null)}} placeholder="sha256:…"/></label>
          <details><summary>Receive a sealed exit</summary><div className="stack">
            <p>Give the sender your public code and confirm its fingerprint separately. <a href="#/security">Link another device</a> to open your journal there.</p>
            {myCode?<><label>Your public recipient code<textarea readOnly rows={3} value={myCode.invite} onFocus={e=>e.target.select()}/></label>
              <code>{myCode.pin}</code><button className="btn" disabled={busy} onClick={()=>doAction(()=>navigator.clipboard.writeText(myCode.invite))}>Copy recipient code</button>
            </>:<button className="btn" disabled={busy} onClick={()=>doAction(async()=>{
              const invite=await ownCode()
              setMyCode({invite,pin:await fingerprint(invite)})
            })}>Show my recipient code</button>}
            <label>Encrypted exit journal<input type="file" disabled={busy} accept=".json" onChange={e=>{const file=e.target.files?.[0];inspect(null);loadArchive(null);if(file)doAction(async()=>loadArchive(await readArchive(file)))}}/></label>
            <label>Independently verified final head<input disabled={busy} value={expectedHead} onChange={e=>{trustHead(e.target.value.trim());inspect(null)}}/></label>
            <button disabled={!archive||!sourcePin||!expectedHead||busy} className="btn" onClick={()=>doAction(async()=>{
              const plain=await withHandoverKey(user.id,realm,seed=>open(archive,seed,realm,'exit'))
              const {book:src}=JSON.parse(plain) as {book:Journal}
              const report=verify(src,sourcePin,expectedHead)
              if(!report.valid||src.state.adoption?.exit?.destination!==realm||src.state.adoption.exit.status!=='sealed')throw Error(report.error||'No signed transfer to this realm.')
              inspect(src)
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
        <p>Your browser encrypts the selected snapshot, discrepancies, links and receipts for you. Review copies cannot authorize a transfer.</p>
        <div><button className="btn" disabled={busy||!actor.roles.some((r:string)=>['owner','publisher','reconciler'].includes(r))} onClick={()=>doAction(async()=>{
          download(await seal(b,await ownCode(),'review',realm),'encrypted-review')
        })}><Download size={15}/> Download encrypted copy</button></div>
        <label>Open a review copy for this realm<input type="file" accept=".json" disabled={busy} onChange={e=>{
          const file=e.target.files?.[0]
          setReview('')
          if(file)doAction(async()=>{
            const doc=await readArchive(file)
            const text=await withHandoverKey(user.id,realm,seed=>open(doc,seed,realm,'review'))
            setReview(JSON.stringify(JSON.parse(text),null,2))
          })
        }}/></label>
        {review&&<><p>Unverified copy for comparison only</p><pre>{review}</pre><button className="btn" onClick={()=>setReview('')}>Close copy</button></>}
      </section>
    </>}
  </div>
}
