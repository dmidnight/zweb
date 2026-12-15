import {useEffect,useRef,useState} from 'react'
import {Copy,ShieldCheck,Wallet} from 'lucide-react'
import {api,command} from './session'
import {validAddress} from './uaddress'
import {errorMessage} from './errors'
import './market-payment.css'

type Terms={
  scheme:string,network:string,asset:string,amount:string,payTo:string,
  extra:{minHeight:number,confirmations:number,dcxNonce:string,market:{kind:string,id:string,vault?:string}}
}
type Challenge={x402Version:number,resource:{url:string},accepts:Terms[]}
export type Order={
  id:string,status:'open'|'pending'|'paid'|'expired',expiresAt:string,
  transaction?:string,required:Challenge
}
export type Beneficiary={id:string,receiver:string}
export function validBeneficiary(value?:Beneficiary):value is Beneficiary{
  return !!value&&typeof value.id==='string'&&!!value.id&&typeof value.receiver==='string'&&/^[0-9a-f]{64}$/.test(value.receiver)
}
type Props={beneficiary?:Beneficiary,kind:string,id:string,order:Order,expectedAmount?:string|null,refresh:()=>Promise<void>}
const base='/api/market/'
const txPattern=/^[0-9a-f]{64}$/
function quote({kind,id,order,beneficiary}:Props){
  const c=order.required,q=c?.accepts?.[0],extra=q?.extra
  if((kind==='listing'||kind==='purchase')&&id&&/^[a-zA-Z0-9_-]+$/.test(order.id)&&
      ['open','pending','paid','expired'].includes(order.status)&&Number.isFinite(Date.parse(order.expiresAt))&&
      (order.status!=='pending'||txPattern.test(order.transaction??''))&&
      c?.x402Version===2&&c.resource?.url===location.origin+base+'pay/'+order.id&&
      Array.isArray(c.accepts)&&c.accepts.length===1&&q?.scheme==='exact-zec'&&
      q.asset==='ZEC'&&q.network==='zcash:mainnet'&&typeof q.amount==='string'&&
      /^[1-9]\d{0,15}$/.test(q.amount)&&BigInt(q.amount)<=2100000000000000n&&
      extra?.market?.kind===kind&&extra.market.id===id&&
      (kind==='listing'?extra.market.vault===undefined:
       validBeneficiary(beneficiary)&&extra.market.vault===beneficiary.receiver)&&Number.isSafeInteger(extra.minHeight)&&
      extra.minHeight>0&&Number.isSafeInteger(extra.confirmations)&&extra.confirmations>=10&&
      extra.confirmations<=1000&&/^[0-9a-f]{64}$/.test(extra.dcxNonce)&&validAddress(q.payTo))return q
}

async function submit(props:Props,transaction:string){
  const {order}=props
  if(!txPattern.test(transaction)||!quote(props))throw Error('Check the invoice and transaction ID.')
  if((order.transaction&&order.transaction!==transaction)||
      (!order.transaction&&(order.status==='expired'||Date.parse(order.expiresAt)<=Date.now()))){
    await command(base+'correct',{id:order.id,transaction})
  }
  const path=base+'pay/'+order.id
  let challenge:Challenge
  try{return await api(path)}
  catch(e){
    if(!(e instanceof Error&&'status' in e&&e.status===402&&'data' in e))throw e
    challenge=e.data as Challenge
  }
  const accepted=quote({...props,order:{...order,required:challenge}})
  if(!accepted||JSON.stringify(challenge.accepts)!==JSON.stringify(order.required.accepts)||
    JSON.stringify(challenge.resource)!==JSON.stringify(order.required.resource))
    throw Error('The issuer changed the payment terms. Check the original invoice.')
  return api(path,{payment:{x402Version:2,resource:challenge.resource,accepted,payload:{transaction}}})
}

export default function MarketPayment(props:Props){
  const {kind,id,order,refresh}=props
  const [clock,tick]=useState(Date.now)
  const [busy,wait]=useState(false)
  const [unpaid,confirm]=useState(false)
  const [submitted,mark]=useState(false)
  const [notice,tell]=useState('')
  const [error,fail]=useState('')
  const lock=useRef(false)
  const deadline=Date.parse(order.expiresAt)
  useEffect(()=>{
    if(order.status!=='open'||!(deadline>Date.now()))return
    const timer=setTimeout(()=>tick(Date.now()),deadline-Date.now()+10)
    return ()=>clearTimeout(timer)
  },[deadline,order.status])
  const offer=quote(props)
  const pending=order.status==='pending'||!!order.transaction
  const expired=order.status==='expired'||deadline<=Math.max(clock,Date.now())
  // A price change must never prevent reconciliation of funds already sent.
  const changed=props.expectedAmount==null||offer?.amount!==props.expectedAmount
  const canSend=order.status==='open'&&!pending&&!expired&&!submitted&&!changed
  const label=kind==='listing'?'Listing fee':'Credential fee'
  async function run(task:()=>Promise<void>){
    if(lock.current)return
    lock.current=true
    wait(true);fail('');tell('')
    try{await task()}
    catch(e){fail(errorMessage(e))}
    finally{lock.current=false;wait(false)}
  }
  if(order.status==='paid')return <p role="status">{label} paid.</p>
  if(!offer)return <p role="alert">Invoice or vault details could not be verified. Do not send funds. Check the original order with the issuer.</p>
  const amount=offer.amount.padStart(9,'0')
  const zec=amount.slice(0,-8)+'.'+amount.slice(-8)
  return <section className="market-payment stack card" data-order-id={order.id}>
    <div className="page-head">
      <h3><Wallet size={17}/> {label} · {zec} ZEC</h3>
      <span className="badge">{pending?'Pending':expired?'Expired':submitted?'Verify transfer':'Open'}</span>
    </div>
    <small>Invoice {order.id} · Zcash mainnet · {offer.extra.confirmations} confirmations</small>
    {kind==='listing'?<p>Paid to the marketplace operator for publication.</p>:<div className="mk-route">
      <strong>Provider vault</strong><p>{props.beneficiary?.id}</p>
      <p>Compare this receiver fingerprint with the provider’s trusted copy.</p>
      <code>{offer.extra.market.vault}</code>
    </div>}
    {notice&&<p role="status">{notice}</p>}
    {error&&<p role="alert">{error}</p>}
    {changed&&<p role="alert">The current terms have changed or are unavailable. Only reconcile transfers already sent.</p>}
    {canSend?<><p>Send the exact amount once with shielded Ironwood inputs, payment and change. Pay fees separately. Submit the transaction ID by {new Date(deadline).toLocaleString()}.</p>
      <code>{offer.payTo}</code>
      <div className="row">
        <a className="btn" href={'zcash:'+offer.payTo+'?amount='+zec} onClick={event=>{
          if(Date.now()>=deadline||lock.current){event.preventDefault();tick(Date.now())}
        }}>Open Zcash wallet</a>
        <button type="button" className="btn" disabled={busy} onClick={()=>run(async()=>{
          if(Date.now()>=deadline)throw Error('Invoice expired. Do not send funds.')
          await navigator.clipboard.writeText(offer.payTo)
          tell('Address copied. Verify it before sending.')
        })}><Copy size={15}/>Copy address</button>
      </div>
    </>:<p className="payment-warning">Do not pay again. Verify the original payment using its transaction ID.</p>}
    <form className="stack" onSubmit={event=>{
      event.preventDefault()
      const transaction=String(new FormData(event.currentTarget).get('transaction')).trim().toLowerCase()
      run(async()=>{
        mark(true)
        const result=await submit(props,transaction).catch(async e=>{
          await refresh().catch(()=>{})
          throw e
        })
        const receipt=result?.receipt
        if(result?.status==='paid'&&receipt?.success===true&&receipt.invoice===order.id&&
          receipt.market?.kind===kind&&receipt.market.id===id&&receipt.market.vault===offer.extra.market.vault&&receipt.transaction===transaction&&
          receipt.amount===offer.amount&&receipt.network===offer.network&&txPattern.test(receipt.blockHash)&&
          Number.isSafeInteger(receipt.height)&&receipt.height>=offer.extra.minHeight&&
          Number.isSafeInteger(receipt.confirmations)&&receipt.confirmations>=offer.extra.confirmations)
          tell('Payment confirmed.')
        else if(result?.status==='pending'&&result.transaction===transaction)tell('Waiting for confirmations. Verify again later.')
        else throw Error('Settlement could not be confirmed.')
        await refresh()
      })
    }}>
      <label>Zcash transaction ID<input key={order.id+order.transaction} name="transaction" required autoComplete="off"
        spellCheck={false} defaultValue={order.transaction??''} pattern="[0-9a-fA-F]{64}"/></label>
      <small>{pending?'Changing the submitted transaction requires your passkey.':expired?
        'Approve with your passkey to reconcile a payment sent before expiry.':
        'The issuer can see the transaction ID and amount. No memo is required.'}</small>
      <div><button className="btn primary" disabled={busy}><ShieldCheck size={16}/>Verify payment</button></div>
    </form>
    {expired&&!pending&&!submitted&&!changed&&<div className="stack">
      <label><input type="checkbox" checked={unpaid} onChange={event=>confirm(event.target.checked)}/> I checked my wallet and no payment was sent.</label>
      <div><button type="button" className="btn" disabled={!unpaid||busy} onClick={()=>run(async()=>{
        await command(base+'retry',{kind,id})
        await refresh()
      })}>Request new invoice</button></div>
    </div>}
  </section>
}
