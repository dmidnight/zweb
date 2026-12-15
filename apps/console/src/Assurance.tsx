import {errorMessage} from './errors'
import {useState} from 'react'
import {formalScope} from '../../../packages/designer/assurance.ts'
import {runtime} from '../../../packages/designer/runtime.ts'

type Policy={
  version:number,floor:string,pins:string[],revoked:string[],scope?:{runtime:string}
}
type Changes={
  raise:{floor:string},scope:{scope:ReturnType<typeof formalScope>},
  pin:{fingerprint:string},revoke:{fingerprint:string}
}
type Props={
  state:{assurance?:Policy,actor:{roles:string[]}},
  send:(command:Record<string,unknown>)=>Promise<unknown>
}

export default function Assurance({state,send}:Props){
  const policy=state.assurance
  const [pin,setPin]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const owner=state.actor.roles.includes('owner')
  async function change<T extends keyof Changes>(type:T,input:Changes[T]){
    if(busy||!policy)return
    setBusy(true);setError('')
    try{await send({type:'assurance.'+type,version:policy.version,...input});setPin('')}
    catch(e){setError(errorMessage(e))}
    finally{setBusy(false)}
  }
  const levels=['standard','enhanced','high']
  return <section className="stack" style={{overflowWrap:'anywhere'}}>
    <h1>Publication assurance</h1>
    <div className="card stack" style={{padding:20}}>
      <h2>Installed evaluator</h2><code>{runtime}</code>
      <p>Activation binds the compiled source, verification results and evidence to this evaluator fingerprint. An evaluator change suspends existing work until reauthorization.</p>
    </div>
    {!policy?<p>This workspace predates verification policies.</p>:<>
      <div className="card stack" style={{padding:20}}>
        <h2>Receiver policy · revision {policy.version}</h2>
        <p>Minimum level <strong>{policy.floor}</strong>. Raising this floor blocks existing work below the new level. This change is irreversible.</p>
        {owner&&<div className="row">{levels.slice(levels.indexOf(policy.floor)+1).map(floor=>
          <button key={floor} className="btn" disabled={busy||!policy.pins.length}
            onClick={()=>confirm('Raise minimum level to '+floor+' and suspend all lower-assurance operations?')&&change('raise',{floor})}>Raise to {floor}</button>)}</div>}
        <p className="muted">Enhanced requires solver evidence. High adds bounded exploration and separate technical review.</p>
      </div>
      <section className="card stack" style={{padding:20}}>
        <h2>Restricted formal scope</h2>
        <p>Only human steps without external effects qualify. The checker proves the required dependencies, their order and permanent checker revocation. The runtime, application code outside these checks, delivery and real-world claims remain trusted assumptions.</p>
        <code>{formalScope().profile}</code>
        {policy.scope?.runtime===runtime?<strong>Approved for this evaluator</strong>:owner?<div>
          <button className="btn" disabled={busy||!policy.pins.length}
            onClick={()=>confirm('Allow publication under the restricted positive guard proof for this exact evaluator?')&&change('scope',{scope:formalScope()})}>Approve restricted scope</button>
        </div>:<span>Requires owner approval.</span>}
      </section>
      <section className="card stack" style={{padding:20}}>
        <h2>Trusted receiver checkers</h2>
        <p>Use a checker you control independently of the publisher. Confirm its public signing key fingerprint through a separate trusted channel before adding it.</p>
        {owner&&<form className="stack" onSubmit={e=>{e.preventDefault();change('pin',{fingerprint:pin.trim()})}}>
          <input aria-label="Checker fingerprint" value={pin} onChange={e=>setPin(e.target.value)} placeholder="sha256:…"/>
          <div><button className="btn primary" disabled={busy||!/^sha256:[a-f0-9]{64}$/.test(pin.trim())}>Trust checker</button></div>
        </form>}
        {policy.pins.map((fingerprint:string)=><div className="page-head" key={fingerprint}>
          <code>{fingerprint}</code>{owner&&<button className="btn danger" disabled={busy}
            onClick={()=>confirm('Permanently revoke this checker and suspend work relying on it?')&&change('revoke',{fingerprint})}>Revoke</button>}</div>)}
        {policy.revoked.map((id:string)=><div key={id}>Revoked · <code>{id}</code></div>)}
      </section>
      {error&&<p role="alert">{error}</p>}
    </>}
  </section>
}
