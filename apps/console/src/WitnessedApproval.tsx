import {useEffect, useState, type FormEvent, type ReactNode} from 'react'
import {flushSync} from 'react-dom'
import {createRoot} from 'react-dom/client'
import {Download} from 'lucide-react'
import {readProofs, reviewIntent, reviewLocator, type WitnessedProof, type WitnessedBinding} from './witnessed'
import {errorMessage} from './errors'
import {AuthorityDetails,HistorySelector,type Proposal} from './WitnessedHistory'
import './witnessed.css'

function downloadIntent(raw:string){
  const url=URL.createObjectURL(new Blob([raw],{type:'application/json'}))
  const link=document.createElement('a')
  link.download='intent.json'
  link.href=url
  link.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}
type Request=ReturnType<typeof reviewIntent>|ReturnType<typeof reviewLocator>
const titles={
  publish:'Sign the public locator',
  bind:'Authorize this signing group',
  approve:'Approve this workspace action',
  recover:'Authorize passkey replacement'
}
type Props={request:Request,finish:(proofs?:WitnessedProof[])=>void}
function ProofDialog({request,finish}:Props){
  const [error,report]=useState('')
  const [busy,setBusy]=useState(false)
  const [expired,expire]=useState(false)
  useEffect(()=>{
    const id=setTimeout(()=>expire(true),Math.max(0,request.expires*1000-Date.now()))
    return ()=>clearTimeout(id)
  },[request])
  async function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(busy || expired)return
    const files=new FormData(event.currentTarget).getAll('proofs').filter((f):f is File=>f instanceof File && f.size>0)
    setBusy(true)
    try{
      const proofs=await readProofs(files,request.threshold)
      if(Date.now()>=request.expires*1000)expire(true)
      else finish(proofs)
    }catch(e){report(errorMessage(e))}
    finally{setBusy(false)}
  }
  return <form className="stack" onSubmit={submit}>
      <div>
        <div className="eyebrow">Offline approval · Expires {new Date(request.expires*1000).toLocaleTimeString()}</div>
        <h2 id="witnessed-title">{titles[request.action]}</h2>
        <p>{request.audience}</p>
      </div>
      <AuthorityDetails pin={request}/>
      <details><summary>Review request details and digest</summary>
        {request.action!=='publish'&&<code>{request.userId}</code>}<code>{request.digest}</code>
        <pre>{JSON.stringify(JSON.parse(request.raw),null,2)}</pre>
      </details>
      <p>Check the service, action and identity on the signing device. Sign the exact file once per required signer, saving each proof separately.</p>
      <code className="witnessed-cli">zweb-authority sign KEYFILE intent.json &gt; proof.json</code>
      <div><button type="button" className="btn" disabled={expired} onClick={()=>downloadIntent(request.raw)}><Download size={16}/>Download intent</button></div>
      <label>Public proof files
        <input type="file" multiple required name="proofs" accept="application/json,.json" disabled={busy||expired} onChange={()=>report('')}/>
        <span className="muted">Select all proofs together. Keep private keys offline.</span>
      </label>
      {(error||expired)&&<p role="alert">{expired?'This approval expired. Cancel and start again.':error}</p>}
      <div className="row">
        <button className="btn primary" disabled={busy||expired}>Continue with proofs</button>
        <button type="button" className="btn" onClick={()=>finish()}>Cancel</button>
      </div>
    </form>
}

// A native modal also works above another wallet confirmation dialog.
let open=false
async function modal<T>(content:(finish:(value?:T)=>void)=>ReactNode){
  if(open)throw Error('Finish the current offline approval first.')
  const host=document.createElement('dialog')
  host.className='w5-dialog witnessed-approval'
  host.setAttribute('aria-labelledby','witnessed-title')
  document.body.append(host)
  const root=createRoot(host)
  open=true
  try{
    return await new Promise<T>((resolve,reject)=>{
      const finish=(value?:T)=>value===undefined?reject(Error('Offline approval stopped.')):resolve(value)
      host.addEventListener('cancel',event=>{event.preventDefault();finish()})
      flushSync(()=>root.render(content(finish)))
      host.showModal()
    })
  }finally{
    open=false
    host.close()
    root.unmount()
    host.remove()
  }
}
export function requestProofs(...args:Parameters<typeof reviewIntent>){
  const request=reviewIntent(...args)
  return modal<WitnessedProof[]>(finish=><ProofDialog request={request} finish={finish}/>)
}

export async function signLocator(raw:unknown,binding:WitnessedBinding){
  const request=reviewLocator(raw,binding)
  const proofs=await modal<WitnessedProof[]>(finish=><ProofDialog request={request} finish={finish}/>)
  return {issued:request.issued,expires:request.expires,proofs}
}

export function chooseRecovery(current:WitnessedBinding){
  if(!current?.did||!current.head)throw Error('Missing signing group. Stop and check your workspace account.')
  return modal<Proposal|null>(finish=><div className="stack">
    <h2 id="witnessed-title">Who will approve your recovery?</h2>
    <AuthorityDetails pin={current}/>
    <button type="button" className="btn primary" onClick={()=>finish(null)}>Use current signers</button>
    <details><summary>Lost access to your signing keys?</summary>
      <div className="stack">
        <p>Use a witnessed recovery from your recovery group. Compare the new head with an independent copy before sending the public history to this workspace.</p>
        <HistorySelector recovery current={current} submit={async proposal=>finish(proposal)}/>
      </div>
    </details>
    <button type="button" className="btn" onClick={()=>finish()}>Cancel</button>
  </div>)
}
