import {useState} from 'react'
import {readHistory,type WitnessedBinding} from './witnessed'
import {errorMessage} from './errors'

export type Proposal=Awaited<ReturnType<typeof readHistory>>

export function AuthorityDetails({pin}:{pin:WitnessedBinding}){
  return <div className="witnessed-details">
    <p><strong>{pin.network}</strong> · Epoch {pin.epoch}
      {pin.threshold && <> · {pin.threshold} {pin.threshold===1?'signer':'signers'} required</>}</p>
    <div>Group DID <code>{pin.did}</code></div>
    <div>History head <code>{pin.head}</code></div>
  </div>
}

type Props={current?:WitnessedBinding,recovery?:boolean,submit:(proposal:Proposal)=>Promise<void>}
export function HistorySelector({current,recovery=false,submit}:Props){
  const [proposal,setProposal]=useState<Proposal>()
  const [busy,setBusy]=useState(false)
  const [error,report]=useState('')
  const [checked,confirm]=useState(false)
  async function choose(file?:File){
    if(busy)return
    report('');confirm(false);setProposal(undefined)
    if(!file)return
    setBusy(true)
    try{
      const candidate=await readHistory(file,current)
      if(recovery && !candidate.recovered)throw Error('Choose the witnessed recovery history for this identity.')
      setProposal(candidate)
    }
    catch(e){report(errorMessage(e))}
    finally{setBusy(false)}
  }
  async function proceed(){
    if(!proposal || busy || !checked)return
    setBusy(true);report('')
    try{await submit(proposal)}
    catch(e){report(errorMessage(e))}
    finally{setBusy(false)}
  }
  return <div className="stack">
    <label>{recovery?'Public recovery history':'Public history file'}
      <input type="file" accept="application/json,.json" disabled={busy} onChange={e=>choose(e.target.files?.[0])}/>
    </label>
    {proposal&&<>
      <div><h3>Proposed authority</h3><AuthorityDetails pin={proposal.binding}/></div>
      <label className="witnessed-confirm"><input type="checkbox" checked={checked} disabled={busy} onChange={e=>confirm(e.target.checked)}/>
        I compared the DID and history head with my independent record and saved my recovery keys.
      </label>
      <div><button type="button" className="btn primary" disabled={busy||!checked} onClick={proceed}>{busy?'Waiting for approval…':recovery?'Use replacement signers':'Review and sign'}</button></div>
    </>}
    {error&&<p role="alert">{error}</p>}
  </div>
}
