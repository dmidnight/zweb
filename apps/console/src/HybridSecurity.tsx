import {HybridDiscovery} from './HybridDiscovery'
import {ShieldCheck} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import {api,command} from './session'
import type {HybridBinding} from './hybrid'
import {requestProofs} from './HybridApproval'
import {AuthorityDetails,HistorySelector,type Proposal} from './HybridHistory'

export function HybridSecurity({wallet,current}:{wallet:string,current?:HybridBinding}){
  async function bind(proposal:Proposal){
    const {history,binding}=proposal
    const {network,did,head,epoch}=binding
    const prior=current?{did:current.did,head:current.head,epoch:current.epoch}:null
    const digest=hash(['zweb.wallet.bind/1',prior,{did,head,epoch},network])
    const {intent,requestId}=await api('/api/auth/hybrid/options',{history,network,did,head})
    const proofs=await requestProofs(intent,{action:'bind',origin:location.origin,userId:wallet,binding,digest})
    await command('/api/auth/hybrid/verify',{requestId,proofs})
    localStorage.setItem('web5.session.changed',crypto.randomUUID())
    location.reload()
  }
  return <section className="card stack hybrid-security">
    <div className="page-head">
      <h2><ShieldCheck size={18}/> Hybrid approvals</h2>
      <span className="badge">{current?'Active':'Optional'} · Experimental</span>
    </div>
    <p>Require separate Ed25519 and ML-DSA-65 signatures for passkey approvals and account recovery. Signing keys stay on your own device.</p>
    {current&&<AuthorityDetails pin={current}/>}
    <details>
      <summary>{current?'Advance the witnessed history':'Connect a hybrid identity'}</summary>
      <div className="stack">
        <p>Use the public history from <code>zweb-authority</code>. The wallet will receive the history, including the public keys of your signers, recovery group and witnesses.</p>
        <p><strong>This binding is permanent.</strong> Keep your signing and recovery keys separately from your wallet kit. Losing them may lock you out. You can only advance the binding with a witnessed successor.</p>
        <p>This signs out other sessions and revokes your lease renewal grant.</p>
        <HistorySelector current={current} submit={bind}/>
      </div>
    </details>
    {current&&<HybridDiscovery pin={current}/>}
  </section>
}
