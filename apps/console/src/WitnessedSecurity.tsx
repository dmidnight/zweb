import {WitnessedDiscovery} from './WitnessedDiscovery'
import {ShieldCheck} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import {api,command} from './session'
import type {WitnessedBinding} from './witnessed'
import {requestProofs} from './WitnessedApproval'
import {AuthorityDetails,HistorySelector,type Proposal} from './WitnessedHistory'

export function WitnessedSecurity({wallet,current}:{wallet:string,current?:WitnessedBinding}){
  async function bind(proposal:Proposal){
    const {history,binding}=proposal
    const {network,did,head,epoch}=binding
    const prior=current?{did:current.did,head:current.head,epoch:current.epoch}:null
    const digest=hash(['zweb.wallet.bind/1',prior,{did,head,epoch},network])
    const {intent,requestId}=await api('/api/auth/witnessed/options',{history,network,did,head})
    const proofs=await requestProofs(intent,{action:'bind',origin:location.origin,userId:wallet,binding,digest})
    await command('/api/auth/witnessed/verify',{requestId,proofs})
    localStorage.setItem('web5.session.changed',crypto.randomUUID())
    location.reload()
  }
  return <section className="card stack witnessed-security">
    <div className="page-head">
      <h2><ShieldCheck size={18}/> Offline co-approval</h2>
      <span className="badge">{current?'Active':'Advanced'}</span>
    </div>
    <p>Require an additional group of offline ML-DSA-65 signers for wallet actions and recovery. Only public proofs enter the browser.</p>
    {current&&<AuthorityDetails pin={current}/>}
    <details>
      <summary>{current?'Advance the witnessed history':'Connect a signing group'}</summary>
      <div className="stack">
        <p>Use the public history from <code>zweb-authority</code>. The wallet will receive the history, including the public keys of your signers, recovery group and witnesses.</p>
        <p><strong>This binding is permanent.</strong> Keep your signing and recovery keys separately from your wallet kit. Losing them may lock you out. You can only advance the binding with a witnessed successor.</p>
        <p>This signs out other sessions and revokes any existing storage renewal grant.</p>
        <HistorySelector current={current} submit={bind}/>
      </div>
    </details>
    {current&&<WitnessedDiscovery pin={current}/>}
  </section>
}
