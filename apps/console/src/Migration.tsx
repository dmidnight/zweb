import {errorMessage} from './errors'
import {useState} from 'react'
import {hash} from '../../../packages/kernel/index.ts'
import {exportCommand,inspect,pack,preview} from '../../../packages/designer/migration.ts'
import './migration.css'

type Row={
  id:string, revision:number, lock:string, retained:string[], invalidated:string[], blocked:string|null
}
type Plan={process:string,target:string,rows:Row[],commitments:{orders:unknown[],missions:unknown[]}}
type Result={status:string,reason?:string|null}
type Batch={
  id:string,digest:string,controller:string,status:string,checkpoint:number,
  results:Result[],approval?:{actor:string},plan:Plan
}
type Definition={object:string}
type JournalEvent={digest:string,body:{seq:number,command:{type:string,definition?:Definition}}}
type ExportEvent=JournalEvent&{body:{command:{type:'migration.export',definition:Definition}}}
type Props={
  state:{now:string,actor:{id:string,controller:string,roles:string[]},designer:{definitions:Definition[]},migrations?:{batches:Batch[]}},
  book:{realm:string,events:JournalEvent[],state:Record<string,unknown>},
  send:(command:{type:string,[key:string]:unknown})=>Promise<unknown>,
  navigate:(page:string,id?:string)=>void
}
function Rows({plan,results=[]}:{plan:Plan,results?:Result[]}){
  return <div className="mig-rows">
    {plan.rows.map((r,i)=><details key={r.id}>
      <summary>{r.id} · revision {r.revision} · {results[i]?.status||r.blocked||'Eligible'}</summary>
      {results[i]?.reason&&<p>{results[i].reason}</p>}
      <p>Retain {r.retained.join(', ')||'none'}</p>
      <p>Reopen {r.invalidated.join(', ')||'none'}</p>
      <code>{r.lock} → {plan.target}</code>
    </details>)}
    <details><summary>Preserved commitments · {plan.commitments.orders.length} orders and {plan.commitments.missions.length} missions</summary>
      <pre>{JSON.stringify(plan.commitments,null,2)}</pre></details>
  </div>
}

export default function Migration({state,send,navigate,book}:Props){
  const [family,pick]=useState('')
  const [pin,trust]=useState('')
  const [realm,expect]=useState('')
  const [file,load]=useState<unknown>(null)
  const [error,report]=useState('')
  const [busy,setBusy]=useState(false)
  const store=state.migrations
  const processes=state.designer.definitions.filter(d=>d.object!=='process-change')
  const process=processes.find(d=>d.object===family)?.object??processes[0]?.object
  const plan:Plan|undefined=process?preview(book.state,process,state.now):undefined
  const designer=state.actor.roles.includes('designer')
  const publisher=state.actor.roles.includes('publisher')
  const exports=book.events.filter((e):e is ExportEvent=>e.body.command.type==='migration.export').slice().reverse()
  async function run(fn:()=>Promise<unknown>){
    if(busy)return
    setBusy(true)
    report('')
    try{await fn()}catch(e){report(errorMessage(e))}finally{setBusy(false)}
  }
  function download(event:ExportEvent){
    const a=document.createElement('a')
    const url=URL.createObjectURL(new Blob([JSON.stringify(pack(book,event))],{type:'application/json'}))
    a.href=url
    a.download=event.body.command.definition.object+'-'+event.body.seq+'.json'
    a.click()
    setTimeout(()=>URL.revokeObjectURL(url),2000)
  }
  let verified,problem
  if(file&&pin&&realm)try{verified=inspect(file,pin,realm)}catch(e){problem=errorMessage(e)}
  return <div className="stack migration">
    <div className="page-head"><h1>Process packages</h1><button className="btn" onClick={()=>navigate('designer')}>Process studio</button></div>
    {error&&<p role="alert">{error}</p>}
    <section className="card stack">
      <h2>Import signed source</h2>
      <p className="muted">Obtain the source realm and its signing key fingerprint independently. The source authority attests to this export. Your organization must review and publish the new draft before use.</p>
      <label>Signed package<input type="file" accept=".json" onChange={e=>{
        const selected=e.target.files?.[0]
        load(null)
        if(selected)run(async()=>{
          if(selected.size>500000)throw Error('Package too large.')
          load(JSON.parse(await selected.text()))
        })
      }}/></label>
      <label>Expected realm<input value={realm} onChange={e=>expect(e.target.value.trim())}/></label>
      <label>Trusted key fingerprint<input value={pin} placeholder="sha256:…" onChange={e=>trust(e.target.value.trim())}/></label>
      {problem&&<p role="alert">{problem}</p>}
      {verified&&<>
        <strong>Verified source · {verified.definition.object} · {verified.level}</strong>
        <pre>{JSON.stringify(verified.definition,null,2)}</pre>
        <button className="btn primary" disabled={busy||!designer} onClick={()=>run(async()=>{
          const draftId=crypto.randomUUID()
          await send({type:'migration.import',file,pin,sourceRealm:realm,draftId})
          navigate('designer',draftId)
        })}>Sign import as draft</button>
      </>}
    </section>
    <section className="card stack">
      <h2>Export and upgrade</h2>
      {!process?<p>Publish a business process in Process studio first.</p>:<>
        <label>Active process<select value={process} onChange={e=>pick(e.target.value)}>{processes.map(p=><option key={p.object}>{p.object}</option>)}</select></label>
        <p className="muted">The package includes the process definition, publisher identifier, approval assertion and service signature. Share only with an authorized recipient.</p>
        <button className="btn" disabled={busy||!publisher} onClick={()=>run(()=>send(exportCommand(state,process)))}>Sign package as publisher</button>
        {exports.map(e=><details key={e.digest}><summary>{e.body.command.definition.object} · export #{e.body.seq}</summary>
          <p>Realm <code>{book.realm}</code></p>
          <p>Key <code>{hash(pack(book,e).publicKey)}</code></p>
          <button className="btn" onClick={()=>download(e)}>Download signed JSON</button>
        </details>)}
        <h3>Upgrade existing cases</h3>
        {!plan?.rows.length?<p>No cases on earlier versions.</p>:<>
          <Rows plan={plan}/>
          <button className="btn primary" disabled={busy||!designer||!plan.rows.some(r=>!r.blocked)}
            onClick={()=>run(()=>send({type:'migration.plan',process,preview:hash(plan)}))}>Propose this mapping</button>
        </>}
      </>}
    </section>
    {store?.batches.map(b=>{
      const sign=(name:string,extra={})=>run(()=>send({type:'migration.'+name,batch:b.id,digest:b.digest,...extra}))
      return <section key={b.id} className="card stack">
        <h2>{b.plan.process} · {b.status} · {b.checkpoint}/{b.plan.rows.length}</h2>
        <code>{b.digest}</code>
        <Rows plan={b.plan} results={b.results}/>
        <div className="row">
          {b.status==='proposed'&&publisher&&b.controller!==state.actor.controller&&<button className="btn primary" disabled={busy} onClick={()=>sign('approve')}>Approve mapping</button>}
          {b.status==='running'&&b.approval?.actor===state.actor.id&&<button className="btn primary" disabled={busy} onClick={()=>sign('next',{checkpoint:b.checkpoint})}>Process {b.plan.rows[b.checkpoint].id}</button>}
          {publisher&&['running','proposed'].includes(b.status)&&<button className="btn" disabled={busy} onClick={()=>sign('stop')}>Stop remaining rows</button>}
        </div>
      </section>
    })}
  </div>
}
