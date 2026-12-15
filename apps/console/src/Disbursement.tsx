import {useEffect,useRef,useState,type FormEvent} from 'react'
import {Download,Plus} from 'lucide-react'
import {hash} from '../../../packages/kernel/index.ts'
import {validAddress} from './uaddress'
import {command} from './session'
import {errorMessage} from './errors'
import './disbursement.css'

type Vault={id:string,realm:string,name:string,receiver:string,groupKey:string,digest:string,signers:string[],threshold:number,status:string,dailyLimit:string}
type Instruction={network:string,asset:string,profile:string,threshold:number,id:string,realm:string,vault:string,vaultFingerprint:string,groupKey:string,policyDigest:string,
  recipient:string,amount:string,maxFee:string,expiresAt:string,expiryHeight:number,reason:string}
export type Spend={
  id:string,digest:string,package:Instruction,approvals:string[],proposer:string,createdAt:string,
  status:'pending'|'approved'|'exported'|'expired'|'cancelled'|'settled',
  migration?:string
  receipt?:{transaction:string,fee:string}
}
type Props={vault:Vault,successor?:(Vault&{migrationReady?:boolean,address?:string,predecessor?:string}),userId:string,payments:Spend[],owner:boolean,refresh:()=>Promise<void>,observerReady:boolean,chainHeight:number|null}
const base='/api/treasury/spend/'
const zats='[1-9][0-9]{0,15}'
const amount=(value:string)=>BigInt(value).toLocaleString()+' zats'
function checked(s:Spend,v:Vault){
  const p=s.package
  return p.network==="zcash:mainnet"&&p.asset==="ZEC"&&p.profile==="zweb.vault.payment/1"&&p.threshold===v.threshold&&
    s.id===p.id&&s.digest===hash(p)&&p.realm===v.realm&&p.vault===v.id&&
    p.vaultFingerprint===v.receiver&&p.groupKey===v.groupKey&&p.policyDigest===v.digest&&
    validAddress(p.recipient)&&[p.amount,p.maxFee].every(x=>/^[1-9][0-9]{0,15}$/.test(x))&&
    Number.isSafeInteger(p.expiryHeight)&&Number.isFinite(Date.parse(p.expiresAt))
}
function save(s:Spend){
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(s.package)],{type:'application/json'}))
  a.download='payment-'+s.id+'.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
function value(data:FormData,key:string){return String(data.get(key)??'').trim()}

export default function Disbursement(props:Props){
  return <Panel key={JSON.stringify([props.userId,props.vault.id,props.vault.digest,props.vault.status,props.successor?.digest,props.successor?.migrationReady])} {...props}/>
}
function Panel({vault:v,successor,payments,userId,owner,refresh,observerReady,chainHeight}:Props){
  const [open,show]=useState(false)
  const [busy,wait]=useState(false)
  const [error,fail]=useState('')
  const [notice,note]=useState('')
  const [draft,review]=useState<Record<string,unknown>>()
  const [clock,tick]=useState(Date.now)
  const lock=useRef(false)
  const mounted=useRef(true)
  useEffect(()=>{
    mounted.current=true
    const timer=setInterval(()=>tick(Date.now()),15000)
    return ()=>{mounted.current=false;clearInterval(timer)}
  },[])
  const rows=payments.filter(s=>s.package.vault===v.id&&s.package.realm===v.realm)
  const signer=v.signers.includes(userId)
  const target=v.status==='frozen'&&successor?.migrationReady&&successor.status==='pending'&&
    successor.realm===v.realm&&successor.predecessor===v.id&&validAddress(successor.address??'')?successor:undefined
  const active=signer&&(v.status==='active'||!!target)
  const eligible=(s:Spend)=>active&&(target?s.migration===target.id&&s.package.recipient===target.address:!s.migration)
  const scope={realm:v.realm,vaultId:v.id}
  async function submit(op:string,fields:Record<string,unknown>,prior?:Spend){
    if(lock.current)return
    lock.current=true
    wait(true);fail('');note('')
    try{
      if(prior&&!checked(prior,v))throw Error('Payment integrity check failed.')
      if(op==='propose'&&(!active||target&&fields.recipient!==target.address))throw Error('The proposal must use the current vault destination.')
      if(prior&&(op==='handoff'||op==='approve')&&!eligible(prior))throw Error('This instruction is unavailable under the current vault policy.')
      const {spend}: {spend:Spend}=await command(base+op,{...scope,...fields,...(prior?{id:prior.id,digest:prior.digest}:{})})
      if(!mounted.current)return
      if(!checked(spend,v)||prior&&spend.digest!==prior.digest)throw Error('Unexpected payment response. Refresh before retrying.')
      if((op==='propose'||op==='handoff'||op==='approve')&&!eligible(spend))throw Error('The payment does not match the current vault policy. Refresh before continuing.')
      if(op==='propose'&&Object.entries(fields).some(([k,x])=>spend.package[k as keyof Instruction]!==x))throw Error('Payment terms changed. Inspect the proposal before authorizing.')
      if(op==='handoff'){
        if(spend.status!=='exported'||Date.parse(spend.package.expiresAt)<=Date.now())throw Error('No live signing package available.')
        save(spend)
        note('Signing package exported. Each signer must confirm the exported digest independently. No funds have been sent by this action.')
      }else if(op==='propose'){
        show(false);review(undefined);note('Proposed. Your passkey counted as the first approval.')
      }else note('Payment status updated.')
      await refresh()
    }catch(e){fail(errorMessage(e))}
    finally{lock.current=false;wait(false)}
  }
  function propose(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const data=new FormData(e.currentTarget)
    const recipient=value(data,'recipient'),reason=value(data,'reason')
    const amount=value(data,'amount'),maxFee=value(data,'maxFee')
    const expiryHeight=Number(value(data,'expiryHeight'))
    if(target&&recipient!==target.address)return fail('Only the registered successor address is allowed.')
    if(!validAddress(recipient))return fail('Use a valid shielded Zcash mainnet address with a single Orchard receiver.')
    if(!reason)return fail('Explain this payment.')
    if(BigInt(amount)+BigInt(maxFee)>BigInt(v.dailyLimit))return fail('The amount and fee together exceed the vault limit.')
    const expiresAt=new Date(Date.now()+Number(value(data,'minutes'))*60000).toISOString()
    fail('');note('')
    review({recipient,reason,amount,maxFee,expiryHeight,expiresAt})
  }
  if(!active&&!rows.length)return null
  return <section className="disburse">
    <div className="dis-line"><h3>Outgoing payments · {v.name}</h3>
      {active&&<button className="btn small" disabled={busy} type="button" onClick={()=>{show(!open);review(undefined);fail('');note('')}}>{open?'Close proposal':<><Plus size={15}/>{target?'Propose migration transfer':'Propose payment'}</>}</button>}
    </div>
    {target&&<div className="dis-form">
      <strong>Migration to {target.name}</strong>
      <p>Only the successor can receive funds. Check its address on each device. The original quorum and spending limit still apply. Use the external wallet to sign and broadcast, then reconcile each transfer here.</p>
      <div>Successor policy digest<code>{target.digest}</code></div>
      <div>Successor address<code>{target.address}</code></div>
    </div>}
    {!observerReady&&active&&<p>Configure the settlement observer to enable signing package export.</p>}
    {active&&open&&<form onSubmit={propose}>
      <fieldset disabled={busy||!!draft} className="dis-form">
        <label>Shielded recipient<input required autoComplete="off" name="recipient" readOnly={!!target} defaultValue={target?.address} placeholder="u1…" maxLength={106}/></label>
        <div className="dis-pair">
          <label>Amount in zatoshis<input name="amount" required inputMode="numeric" pattern={zats}/></label>
          <label>Maximum fee in zatoshis<input name="maxFee" required inputMode="numeric" pattern={zats}/></label>
          <label>Transaction expiry height<input name="expiryHeight" required type="number" min={Math.max(3428143,(chainHeight??0)+1)} max={chainHeight?chainHeight+1440:2147483647}/></label>
          <label>Approval window<select name="minutes" defaultValue="60"><option value="15">15 minutes</option><option value="60">1 hour</option><option value="360">6 hours</option><option value="1440">24 hours</option></select></label>
        </div>
        <p>{chainHeight?'Zcash tip '+chainHeight+'. ':'Confirm the latest chain height. '}Select an expiry within 1,440 blocks. The signing window closes at the first expiry.</p>
        <label>Reason<input name="reason" required maxLength={240}/></label>
        {!draft&&<button className="btn" type="submit">Review payment</button>}
      </fieldset>
      {draft&&<div className="dis-form">
        <strong>Review your first approval</strong>
        <code>{String(draft.recipient)}</code>
        <p>Send {amount(String(draft.amount))} from {v.name} with a fee up to {amount(String(draft.maxFee))}. Approvals expire {String(draft.expiresAt)}.</p>
        <div className="dis-line"><button className="btn" type="button" disabled={busy} onClick={()=>review(undefined)}>Edit</button>
          <button className="btn primary" type="button" disabled={busy} onClick={()=>submit('propose',draft)}>Approve proposal</button></div>
      </div>}
    </form>}
    {error&&<p role="alert">{error}</p>}
    {notice&&<p role="status">{notice}</p>}
    {!rows.length&&!open&&<p>No payment proposals yet.</p>}
    {rows.map(s=>{
      const p=s.package
      if(!checked(s,v))return <p key={s.id} role="alert">Payment integrity check failed. Verify the vault policy and refresh.</p>
      const expired=Date.parse(p.expiresAt)<=clock||chainHeight!==null&&chainHeight>=p.expiryHeight
      const exported=s.status==='exported'
      return <details key={s.id}>
        <summary>{amount(p.amount)} · {s.status} · {s.approvals.length} of {v.threshold} approvals</summary>
        <div className="dis-form">
          <strong>{p.reason}</strong>
          {s.migration&&<div>Successor vault ID<code>{s.migration}</code></div>}
          <div>Recipient<code>{p.recipient}</code></div>
          <p>Fee ceiling {amount(p.maxFee)} · Expires at block {p.expiryHeight} or {p.expiresAt}</p>
          <div>Instruction digest<code>{s.digest}</code></div>
          <div>Approved by{s.approvals.map(id=><code key={id}>{id}</code>)}</div>
          {expired&&['approved','pending','exported'].includes(s.status)&&<p>Signing window closed. Reconcile any prior transfer before proposing a replacement.</p>}
          {exported&&<p>Do not initiate another payment. Confirm this digest on each signer’s own device before signing offline. Keep the package private.</p>}
          <div className="dis-line">
            {eligible(s)&&!expired&&s.status==='pending'&&!s.approvals.includes(userId)&&<button className="btn primary" disabled={busy} onClick={()=>submit('approve',{},s)}>Approve payment</button>}
            {eligible(s)&&!expired&&(s.status==='approved'||exported)&&<button className="btn" disabled={busy||!observerReady} onClick={()=>exported?save(s):submit('handoff',{},s)}><Download size={15}/>{exported?'Download again':'Export signing package'}</button>}
            {(owner||signer)&&['pending','approved','expired'].includes(s.status)&&<button className="btn danger" disabled={busy} onClick={()=>submit('cancel',{},s)}>Cancel payment</button>}
          </div>
          {exported&&(owner||signer)&&<form className="dis-form" onSubmit={e=>{
            e.preventDefault()
            const d=new FormData(e.currentTarget)
            void submit('reconcile',{transaction:value(d,'transaction'),fee:value(d,'fee'),signature:value(d,'signature')},s)
          }}>
            <strong>Reconcile confirmed payment</strong>
            <p>Use the independent observer’s signed receipt for this exact instruction. Never paste a spending key or share.</p>
            <label>Transaction ID<input name="transaction" required autoComplete="off" pattern="[0-9a-f]{64}"/></label>
            <label>Actual fee in zatoshis<input name="fee" required inputMode="numeric" pattern={zats}/></label>
            <label>Observer signature<input name="signature" required autoComplete="off" spellCheck={false} pattern="[A-Za-z0-9_\-]{4412}" title="ML-DSA-65 signature in unpadded base64url"/></label>
            <button className="btn primary" disabled={busy||!observerReady}>Verify settlement</button>
          </form>}
          {s.receipt&&<div>Settled · fee {amount(s.receipt.fee)}<code>{s.receipt.transaction}</code></div>}
        </div>
      </details>
    })}
  </section>
}
