import {useEffect,useMemo,useRef,useState} from 'react'
import {Bot,Clock3,Copy,HardDrive,RefreshCw,ShieldCheck,Wallet} from 'lucide-react'
import {api,command} from './session'
import {validAddress} from './uaddress'
import {errorMessage} from './errors'
import './lease.css'

type Plan={bytes:number,days:number,amount:string,pool:string,confirmations:number}
type Offer={asset:string,scheme:string,network:string,payTo:string,amount:string,extra:{confirmations:number,minHeight:number,dcxNonce:string,lease:Plan}}
type Challenge={x402Version:number,accepts:[Offer],resource:{url:string}}
type Order={id:string,status:'open'|'pending'|'expired',transaction?:string,required:Challenge,expiresAt:string}
type Grant={token:string,renewUrl:string,cycles:number,plan:Plan,expiresAt:string}
type SelfHosted={storageMode:'self-hosted',usedBytes:number,quotaBytes:null,lastReceipt:object|null}
type LeaseState={
  storageMode:'hosted',usedBytes:number,
  active:boolean,quotaBytes:number,freeBytes:number,expiresAt:string|null,
  plan:Plan|null,order:Order|null,expiredOrder?:Order|null,lastReceipt:object|null,
  renewal:{remaining:number,expiresAt:string,amount:string}|null
}
const base='/api/lease/'
const date=(stamp:string)=>new Date(stamp).toLocaleString()
function size(bytes:number){
  for(const [unit,count] of [['GiB',2**30],['MiB',2**20],['KiB',1024]] as const)
    if(bytes>=count&&bytes%count===0)return bytes/count+' '+unit
  return bytes.toLocaleString()+' bytes'
}
const zec=(zats:string)=>{
  const n=zats.padStart(9,'0')
  return n.slice(0,-8)+'.'+n.slice(-8)
}
const amount=(s:string)=>typeof s==='string'&&/^[1-9]\d{0,15}$/.test(s)&&BigInt(s)<=2100000000000000n
const positive=(x:number)=>Number.isSafeInteger(x)&&x>0
function supported(p:Plan|null):p is Plan{
  return !!p&&p.pool==='ironwood'&&amount(p.amount)&&positive(p.days)&&positive(p.bytes)&&positive(p.confirmations)
}
function terms(o:Order,p:Plan|null){
  const q=o.required?.accepts?.[0]
  if(supported(p)&&o.required.x402Version===2&&o.required.accepts.length===1&&
    /^[a-zA-Z0-9_-]+$/.test(o.id)&&o.required.resource?.url===location.origin+base+'pay/'+o.id&&
    q?.scheme==='exact-zec'&&q.network==='zcash:mainnet'&&q.asset==='ZEC'&&q.amount===p.amount&&
    q.extra?.confirmations===p.confirmations&&positive(q.extra.minHeight)&&/^[a-f0-9]{64}$/.test(q.extra.dcxNonce)&&
    q.extra.lease?.amount===p.amount&&q.extra.lease.days===p.days&&q.extra.lease.bytes===p.bytes&&
    q.extra.lease.pool===p.pool&&q.extra.lease.confirmations===p.confirmations&&validAddress(q.payTo))return q
}

export default function Lease({user}:{user:{id:string}}){
  const [storage,set]=useState<LeaseState|SelfHosted>()
  const data=storage?.storageMode==='hosted'?storage:undefined
  const [error,fail]=useState('')
  const [notice,tell]=useState('')
  const [busy,wait]=useState(false)
  const [periods,choose]=useState('1')
  const [grant,saveGrant]=useState<Grant>()
  const [clock,tick]=useState(Date.now)
  const locked=useRef(false)
  const generation=useRef(0)
  async function load(){
    const rev=++generation.current
    const state:LeaseState|SelfHosted=await api(base+'status')
    if(rev!==generation.current)return
    if(!state||!Number.isSafeInteger(state.usedBytes)||state.usedBytes<0||
       !(state.storageMode==='self-hosted'&&state.quotaBytes===null||
         state.storageMode==='hosted'&&Number.isSafeInteger(state.quotaBytes)&&state.quotaBytes>=0)){
      set(undefined)
      throw Error('Could not verify the storage settings for this node.')
    }
    if(state.storageMode==='self-hosted'){saveGrant(undefined);tell('')}
    set(state)
    tick(Date.now())
  }
  useEffect(()=>{
    let active=true
    set(undefined);saveGrant(undefined);fail('');tell('')
    load().catch(e=>{if(active)fail(errorMessage(e))})
    return ()=>{active=false;generation.current++}
  },[user.id])
  useEffect(()=>{
    if(!data)return
    const timer=setInterval(()=>tick(Date.now()),1000)
    return ()=>clearInterval(timer)
  },[data])
  async function run(task:()=>Promise<void>){
    if(locked.current)return
    locked.current=true
    wait(true);tell('');fail('')
    try{await task()}
    catch(e){fail(errorMessage(e));await load().catch(()=>{})}
    finally{locked.current=false;wait(false)}
  }
  async function verify(order:Order,transaction:string){
    if(!/^[0-9a-f]{64}$/.test(transaction))throw Error('Enter the transaction ID from your shielded payment.')
    const path=base+'pay/'+order.id
    if((order.transaction&&order.transaction!==transaction)||(!order.transaction&&Date.parse(order.expiresAt)<=Date.now()))await command(base+'correct',{id:order.id,transaction})
    let challenge:Challenge
    try{
      const response=await api(path)
      tell(response.status==='paid'?'Payment confirmed.':'Waiting for confirmation. Do not pay again.')
      return await load()
    }catch(e){
      if(!(e instanceof Error&&'status' in e&&e.status===402&&'data' in e))throw e
      challenge=e.data as Challenge
    }
    const accepted=terms({...order,required:challenge},data?.plan??null)
    if(!accepted||JSON.stringify(order.required.accepts)!==JSON.stringify(challenge.accepts))
      throw Error('Payment terms changed. Check the order before continuing. Do not pay twice.')
    const signature={x402Version:2,resource:challenge.resource,accepted,payload:{transaction}}
    const res=await fetch(path,{method:'POST',redirect:'error',credentials:'same-origin',
      headers:{'Content-Type':'application/json','X-Web5-User':user.id,'PAYMENT-SIGNATURE':btoa(JSON.stringify(signature))},body:'{}'})
    const result=await res.json()
    if(!res.ok)throw Error((result.error||'Unable to verify the payment.')+' Do not pay again.')
    tell(result.status==='paid'?'Payment confirmed. Your storage lease is active.':'Waiting for confirmations. Do not pay again.')
    await load()
  }

  const plan=data?.plan??null,order=data?.order??data?.expiredOrder
  const offer=useMemo(()=>order&&terms(order,plan),[order,plan])
  const expired=!!order&&!(Date.parse(order.expiresAt)>clock)
  const pending=order?.status==='pending'
  const open=!!order&&(pending||!expired)
  const active=!!data?.active&&!!data.expiresAt&&Date.parse(data.expiresAt)>clock
  const cycles=Number(periods),valid=Number.isInteger(cycles)&&cycles>=1&&cycles<=12
  const renewal=data?.renewal
  const authorized=!!renewal&&renewal.remaining>0&&Date.parse(renewal.expiresAt)>clock
  return <div className="stack lease">
    <div className="page-head">
      <div><div className="eyebrow">Personal wallet</div><h1>Storage plan</h1></div>
      <div className="row"><a href="#/storage">My files</a><button className="btn small" disabled={busy} onClick={()=>run(load)}><RefreshCw size={15}/>Refresh usage</button></div>
    </div>
    {error&&<p role="alert">{error}</p>}
    {notice&&<p role="status">{notice}</p>}
    {!storage&&!error&&<p role="status">Checking storage…</p>}
    {storage?.storageMode==='self-hosted'&&<section className="card stack">
      <div className="page-head"><h2><HardDrive size={20}/> Your storage node</h2>
        <span className="badge on">Self-hosted</span>
      </div>
      <div className="lease-grid">
        <div><small>Encrypted data stored</small><strong>{size(storage.usedBytes)}</strong></div>
        <div><small>Capacity</small><strong>Available disk space</strong></div>
        <div><small>Node</small><strong>{location.host}</strong></div>
      </div>
      <p>You run this node. Zweb sets no account quota or expiration date. Keep enough disk space available for your files and backups.</p>
      {storage.lastReceipt&&<details><summary>Previous payment receipt</summary><pre>{JSON.stringify(storage.lastReceipt,null,2)}</pre></details>}
    </section>}
    {data&&<>
      <section className="card stack">
        <div className="page-head"><h2><HardDrive size={20}/> Storage allowance</h2>
          <span className={'badge'+(active?' on':'')}>{active?'Lease active':data.expiresAt?'Lease expired':'Free storage'}</span>
        </div>
        <div className="lease-grid">
          <div><small>Encrypted data stored</small><strong>{size(data.usedBytes)}</strong></div>
          <div><small>Current capacity</small><strong>{size(active?data.quotaBytes:data.freeBytes)}</strong></div>
          {active&&<div><small>Free allowance</small><strong>{size(data.freeBytes)}</strong></div>}
          {data.expiresAt&&<div><small>{active?'Paid through':'Last expiry'}</small><strong>{date(data.expiresAt)}</strong></div>}
        </div>
        {active?<p>After expiry, your free allowance applies. You can still download and delete files. If you exceed the allowance, renew or free up space before uploading more.</p>:
          <p>Your provider includes {size(data.freeBytes)} of storage. You can still download and delete files if you exceed this allowance.</p>}
        {data.lastReceipt&&<details><summary>Latest payment receipt</summary><pre>{JSON.stringify(data.lastReceipt,null,2)}</pre></details>}
      </section>
      {(supported(plan)||data.expiresAt)&&<section className="card stack">
        <div className="page-head"><h2><Clock3 size={19}/> Prepaid capacity</h2><span className="badge">x402 · Shielded ZEC</span></div>
        {supported(plan)?<>
          <div><h3>{size(plan.bytes)} total · {zec(plan.amount)} ZEC per {plan.days} {plan.days===1?'day':'days'}</h3>
          <p>Pay once for each period. Early renewal extends the current expiry. After a lapse, a new period begins at settlement. Capacity stays the same across renewals.</p></div>
          {!open&&<div>
            {expired&&<p className="lease-caution">If you paid the expired invoice, check its transaction below before requesting another quote.</p>}
            <button className="btn primary" disabled={busy||authorized} onClick={()=>run(async()=>{
              await command(base+'order',{plan})
              await load()
            })}>{data.expiresAt?'Renew lease':'Start lease'}</button>
            <p>{authorized?'An agent can request renewals. Revoke its access before ordering manually.':'Your passkey requests a quote. You authorize each payment separately in a Zcash wallet.'}</p>
          </div>}
        </>:<p>The provider has not enabled a supported shielded payment plan. Check back later or use your free allowance.</p>}
      </section>}
      {order&&<section className="card stack">
        <div className="page-head"><h2><Wallet size={19}/> Lease invoice</h2><span className="badge">{pending?'Pending':expired?'Expired':'Open'}</span></div>
        <code>{order.id}</code>
        {offer?<>
          <h3>{zec(offer.amount)} ZEC · Zcash mainnet · {offer.extra.confirmations} confirmations</h3>
          {authorized&&<p className="lease-caution">An agent may already be handling this payment. Check with it before sending funds.</p>}
          {!pending&&!expired&&!authorized?<><p>Send the exact amount once using shielded Ironwood inputs, payment and change. Pay network fees separately. No memo is needed. Submit the transaction ID by {date(order.expiresAt)}. The provider can see your transaction ID and amount.</p>
            <code>{offer.payTo}</code>
            <div className="row">
              <a className="btn" href={'zcash:'+offer.payTo+'?amount='+zec(offer.amount)} onClick={e=>{
                if(Date.parse(order.expiresAt)<=Date.now()){e.preventDefault();fail('Quote expired. Do not send funds.')}
              }}>Open Zcash wallet</a>
              <button className="btn" disabled={busy} onClick={()=>run(async()=>{
                if(Date.parse(order.expiresAt)<=Date.now())throw Error('Quote expired. Do not send funds.')
                await navigator.clipboard.writeText(offer.payTo);tell('Address copied. Verify it before sending.')
              })}><Copy size={15}/>Copy address</button>
            </div>
          </>:<p>Do not pay again. Use your existing transaction ID to check settlement.</p>}
          <form className="stack" onSubmit={e=>{
            e.preventDefault()
            const tx=String(new FormData(e.currentTarget).get('transaction')).trim().toLowerCase()
            run(()=>verify(order,tx))
          }}>
            <label>Zcash transaction ID<input key={order.id+order.transaction} name="transaction" required pattern="[0-9a-fA-F]{64}" autoComplete="off" defaultValue={order.transaction??''} spellCheck={false}/></label>
            {pending&&<p>Changing a submitted transaction ID requires your passkey.</p>}
            {!pending&&expired&&<p>Use your passkey to reconcile a payment sent before the invoice expired.</p>}
            <div><button className="btn primary" disabled={busy}><ShieldCheck size={16}/>Verify payment</button></div>
          </form>
        </>:<p role="alert">Invoice unavailable or terms changed. Contact the provider if you already paid.</p>}
      </section>}
      {(authorized||supported(plan))&&<section className="card stack">
        <h2><Bot size={20}/> Recurring renewals</h2>
        {authorized?<><h3>{renewal.remaining} {renewal.remaining===1?'period':'periods'} remaining · Grant expires {date(renewal.expiresAt)}</h3>
          <p>{zec(renewal.amount)} ZEC per period, plus network fees. Revoking access stops further requests. An existing invoice or a payment already sent may still settle.</p>
          <div className="row">{grant&&grant.expiresAt===renewal.expiresAt&&<button className="btn" disabled={busy} onClick={()=>run(async()=>{
            await navigator.clipboard.writeText(JSON.stringify({...grant,maxFee:''}));tell('Private grant copied. Share it only with your trusted agent.')
          })}>Copy agent grant</button>}
          <button className="btn danger" disabled={busy} onClick={()=>run(async()=>{
            await command(base+'revoke',{});saveGrant(undefined);await load();tell('Agent access revoked.')
          })}>Revoke agent</button></div>
          <p>Keep the grant secret. Copy it before leaving this page. Review the exact terms and set the maximum fee in zatoshis in the agent grant before authorizing a spending wallet. Revoke and reauthorize if lost.</p>
        </>:supported(plan)?<form className="stack" onSubmit={e=>{
          e.preventDefault()
          if(!valid)return
          run(async()=>{
            const next:Grant=await command(base+'grant',{plan,cycles})
            saveGrant(next);await load();tell('Agent authorized. Copy the private grant for your renewal agent.')
          })
        }}>
          <p>An agent can start a lease immediately or renew during the final 20% of each period. It can also restart an expired lease. The grant does not authorize withdrawals. Your agent needs a separately configured spending wallet.</p>
          <div className="row"><label>Renewal periods<input type="number" min={1} max={12} step={1} required value={periods} onChange={e=>choose(e.target.value)}/></label>
            {valid&&<strong>Up to {zec(String(BigInt(plan.amount)*BigInt(cycles)))} ZEC plus network fees</strong>}
          </div>
          {valid&&<p>Authorization lasts up to {(cycles+1)*plan.days} days and ends after {cycles} {cycles===1?'payment':'payments'}. Revoke at any time.</p>}
          <div><button className="btn" disabled={busy||!valid||open}>Authorize agent</button></div>
          {open&&<p>Finish the current invoice before authorizing an agent.</p>}
        </form>:<p>Renewal delegation requires an active payment plan.</p>}
      </section>}
    </>}
  </div>
}
