import {errorMessage} from './errors'
import {useState,type FormEvent} from 'react'
import {ShieldCheck} from 'lucide-react'

import {validKey,type PublicKey} from '../../../packages/pq/index.ts'

type Route={kind:string,url:string,publicKey:PublicKey}
type Registration=Route&{type:'dispatch.route'}
type Intent={
 operation:string,caseId:string,kind:string,status:string,effectId:string,
 receipts?:{signature:string,outcome:string,reference:string}[]
}
type Props={
 state:{actor:{roles:string[]},dispatch?:import("../../../packages/cases/dispatch.ts").Dispatch},
 send:(cmd:Registration)=>Promise<unknown>
}

export default function Delivery({state,send}:Props){
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const [route,setRoute]=useState<Registration|null>(null)
  const {routes=[],outbox=[]}=state.dispatch??{}
  const owner=state.actor.roles.includes('owner')
  function review(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=Object.fromEntries(new FormData(e.currentTarget))
    try{
      const key:unknown=JSON.parse(String(fields.key))
      if(!validKey(key)||Object.keys(key).length!==3)throw Error()
      setRoute({type:'dispatch.route',kind:String(fields.kind),url:String(fields.url),publicKey:key})
      setError('')
    }catch{setError('Use a public ML-DSA-65 JWK with kty, alg and pub only.')}
  }
  async function register(){
    if(!route||busy)return
    setBusy(true)
    try{await send(route);setRoute(null);setError('')}
    catch(e){setError(errorMessage(e))}
    finally{setBusy(false)}
  }
  return <div className="stack" style={{overflowWrap:'anywhere'}}>
    <h1>Delivery</h1>
    <section className="card stack" style={{padding:18}}>
      <h2>Provider routes</h2>
      <p>Each route binds a named action to one HTTPS endpoint and a receipt verification key. Configure the independent delivery worker with that same endpoint.</p>
      {!routes.length&&<p className="muted">No registered destinations.</p>}
      {routes.map((r)=><details key={r.kind}><summary>{r.kind} · {r.url}</summary><code>{JSON.stringify(r.publicKey)}</code></details>)}
      {owner&&<details><summary>Register a new route</summary>
        {!route?<form className="stack" style={{paddingTop:14}} onSubmit={review}>
          <label className="stack">Effect ID<input name="kind" required pattern="[a-z][a-z0-9\-]{0,63}" maxLength={64}/></label>
          <label className="stack">HTTPS destination<input type="url" name="url" required/></label>
          <label>Receipt verification key · public ML-DSA-65 JWK<textarea name="key" required autoComplete="off"/></label>
          <div><button className="btn">Review destination</button></div>
        </form>:<div className="stack" style={{paddingTop:14}}>
          <b>{route.kind} · {route.url}</b><code>{JSON.stringify(route.publicKey)}</code>
          <p>Verify this key directly with the provider. Registration is permanent. Approved deliveries share the case ID, action, outcome and authorization evidence with this provider.</p>
          <div className="row"><button className="btn" disabled={busy} onClick={()=>setRoute(null)}>Cancel</button>
          <button className="btn primary" disabled={busy} onClick={register}><ShieldCheck size={16}/>Sign registration</button></div>
        </div>}
        {error&&<p role="alert">{error}</p>}
      </details>}
    </section>
    <section className="card stack" style={{padding:18}}>
      <h2>Outbox</h2>
      <p className="muted">Sent means a release was recorded. Confirm the outcome with a signed receipt before retrying or replacing the work.</p>
      {!outbox.length&&<p>No delivery intents yet.</p>}
      {[...outbox].reverse().map((row)=><details key={row.operation}>
        <summary>{row.caseId} · {row.kind} <span className="badge">{row.status}</span></summary>
        <p>Operation <code>{row.operation}</code></p><p>Effect <code>{row.effectId}</code></p>
        {row.receipts?.map((r)=><p key={r.signature}>{r.outcome} · {r.reference}</p>)}
      </details>)}
    </section>
  </div>
}
