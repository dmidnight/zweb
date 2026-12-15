import {useEffect,useRef,useState} from 'react'
import {BadgeCheck, Download, Fingerprint, ShieldCheck, Wallet, RefreshCw} from 'lucide-react'
import {bytes} from '../../../packages/kernel/index.ts'
import {validIssuerKey} from '../../../packages/marketplace/index.ts'
import {verifyJwk} from '../../../packages/pq/index.ts'
import {validAddress} from './uaddress'
import './credentials.css'

type Credential={id:string,type:string,issuedAt:string,expiresAt:string,revokedAt:string|null,jwt:string}
type Price={amount:string,network:string,asset:string}
type Terms=Price&{
  scheme:string,payTo:string,
  extra:{minHeight:number,confirmations:number,dcxNonce:string}
}
type Challenge={x402Version:number,resource:{url:string},accepts:[Terms]}
type Order={
  id:string,sourceId:string,expiresAt:string,status:string,required:Challenge,
  agentToken?:string,transaction?:string,receipt?:{transaction:string}
}
type Catalog={credentials:Credential[],orders:Order[],config:(Price&{confirmations:number})|null}
type CredentialProps={
  user:{id:string}
  api:typeof import('./session').api
  command:typeof import('./session').command
}

const endpoint='/api/dcx/'
const account='PasskeyEnrollmentCredential'
const date=(s:string)=>new Date(s).toLocaleString()
const amount=(q:Price)=>{
  const padded=String(q.amount).padStart(9,'0')
  return padded.slice(0,-8)+'.'+padded.slice(-8)
}
const price=(q:Price)=>amount(q)+' ZEC'
function supported(q:Terms){
  return q?.network==='zcash:mainnet' && q.scheme==='exact-zec' && q.asset==='ZEC' &&
    typeof q.amount==='string' && /^[1-9]\d{0,15}$/.test(q.amount) && BigInt(q.amount)<=2100000000000000n &&
    validAddress(q.payTo) &&
    Number.isSafeInteger(q.extra?.minHeight) && q.extra.minHeight>0 &&
    Number.isSafeInteger(q.extra.confirmations) && q.extra.confirmations>0 && !!q.extra.dcxNonce
}

const encode=(data:Uint8Array)=>btoa(String.fromCharCode(...data)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
function parse(part:string){
  if(!/^[A-Za-z0-9_-]+$/.test(part))throw Error('Invalid credential encoding.')
  const raw=Uint8Array.from(atob(part.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  if(encode(raw)!==part)throw Error('Invalid credential encoding.')
  const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))
  if(encode(bytes(value))!==part)throw Error('Invalid credential encoding.')
  return value
}
async function read(path:string,nonce?:string){
  const response=await fetch(endpoint+path,{cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(20000),
    headers:nonce?{'X-Zweb-Nonce':nonce}:undefined})
  if(!response.ok)throw Error('Unable to check the issuer or status.')
  return response.json()
}
async function verify(credential:Credential){
  if(credential.jwt.length>65536)throw Error('Invalid credential size.')
  const [header,body,signature,...extra]=credential.jwt.split('.')
  const h=parse(header),vc=parse(body)
  if(extra.length||Object.keys(h).length!==3||h.alg!=='ML-DSA-65'||h.typ!=='vc+jwt'||typeof h.kid!=='string'||
      vc.credentialStatus?.id!==location.origin+endpoint+'status/'+credential.id||vc.credentialStatus.type!=='EnrollmentStatus'||
      vc.id!=='urn:uuid:'+credential.id||vc.issuer!==location.origin||
      !Array.isArray(vc.type)||vc.type.length!==2||vc.type[0]!=='VerifiableCredential'||vc.type[1]!==credential.type)
    throw Error('Credential does not match the issuer or record.')
  const {keys}:{keys:unknown[]}=await read('jwks')
  const jwk=keys.find(key=>validIssuerKey(location.origin,key)&&key.kid===h.kid)
  if(!jwk||!verifyJwk(jwk,new TextEncoder().encode(header+'.'+body),signature))throw Error('Invalid issuer signature.')
  // Rotation changes the status signer but leaves the issuing key in the
  // trusted history. Never select the live key from the response itself.
  const current=keys.at(-1)
  const nonce=encode(crypto.getRandomValues(new Uint8Array(32)))
  const {signature:proof,...status}=await read('status/'+encodeURIComponent(credential.id),nonce)
  if(!validIssuerKey(location.origin,current)||Object.keys(status).length!==9||
      status.profile!=='zweb.credential-status/1'||status.kind!=='EnrollmentStatus'||status.nonce!==nonce||
      status.kid!==current.kid||status.issuer!==location.origin||status.id!==credential.id||
      !verifyJwk(current,bytes(status),proof))throw Error('Invalid issuer status proof.')
  if(status.active!==true||status.revokedAt!==null||status.expiresAt!==vc.validUntil||
      !(Date.parse(vc.validFrom)<=Date.now()&&Date.now()<Date.parse(vc.validUntil)))
    throw Error('This credential is inactive or expired.')
}
function save(c:Credential){
  const url=URL.createObjectURL(new Blob([c.jwt],{type:'application/vc+jwt'}))
  const a=document.createElement('a')
  a.href=url
  a.download=c.id+'.jwt'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(url),10000)
}

export default function Credentials({user,api,command}:CredentialProps){
  const [data,setData]=useState<Catalog>()
  const [pending,setPending]=useState(false)
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  const [expiry,refreshExpiry]=useState(0)
  const lock=useRef(false)
  async function run(fn:()=>Promise<unknown>){
    if(lock.current)return
    lock.current=true
    setPending(true);setError('');setNotice('')
    try{await fn()}catch(e){setError(e instanceof Error&&e.message||'Unable to complete the operation.')}
    finally{setPending(false);lock.current=false}
  }
  async function load(){
    const next=await api(endpoint+'list',{})
    setData(next)
  }
  useEffect(()=>{run(load)},[user.id])
  useEffect(()=>{
    const now=Date.now()
    const remaining=data?.orders.filter(o=>o.status==='open').map(o=>Date.parse(o.expiresAt)-now).filter(ms=>ms>0)
    if(!remaining?.length)return
    const timer=setTimeout(()=>refreshExpiry(n=>n+1),Math.min(...remaining)+1)
    return ()=>clearTimeout(timer)
  },[data,expiry])
  async function pay(order:Order,transaction:string){
    const path=endpoint+'pay/'+order.id
    let required:Challenge
    try{
      await api(path,{})
      return await load()
    }catch(e){
      if(!(e instanceof Error)||!('status' in e)||e.status!==402||!('data' in e))throw e
      required=e.data as Challenge
    }
    if(required?.x402Version!==2||required.resource?.url!==location.origin+path||
      JSON.stringify(required.accepts)!==JSON.stringify(order.required.accepts))
      throw Error('The payment terms changed. Refresh and review the order.')
    const accepted=required.accepts[0]
    if(!supported(accepted)||!/^[a-f0-9]{64}$/.test(transaction))throw Error('Check the payment terms and transaction ID.')
    const payment={x402Version:2,resource:required.resource,accepted,payload:{transaction}}
    try{
      const result=await api(path,{payment})
      setNotice(result?.order?.status==='issued'?'Payment confirmed. Your credential is available.':'Waiting for confirmations. Do not pay again.')
    }catch(e){
      await load()
      throw Error((e instanceof Error&&e.message||'Unable to check settlement.')+' Do not pay again.')
    }
    await load()
  }
  const active=(c:Credential)=>!c.revokedAt&&Date.parse(c.expiresAt)>Date.now()
  const source=data?.credentials.find(c=>c.type===account&&active(c))
  const q=data?.config
  const stateOf=(o:Order)=>{
    if(o.status!=='open')return o.status
    if(Date.parse(o.expiresAt)<=Date.now())return 'expired'
    const terms=o.required.accepts[0]
    return q&&supported(terms)&&(['network','amount','asset'] as const).every(field=>q[field]===terms[field])&&
      q.confirmations===terms.extra.confirmations?'open':'unavailable'
  }
  const existing=data?.orders.some(o=>o.sourceId===source?.id&&['open','pending','uncertain','paid'].includes(stateOf(o)))
  return <div className="dcxl stack">
    <div className="page-head"><h1>Credentials</h1><button className="btn small" disabled={pending} onClick={()=>run(load)}><RefreshCw size={15}/>Refresh</button></div>
    {error&&<p className="dcxl-error" role="alert">{error}</p>}
    {notice&&<p className="dcxl-good" role="status">{notice}</p>}
    {!data&&pending&&<p>Opening workspace credentials…</p>}
    {data&&<>
      {!source&&<section className="card stack dcxl-intro">
        <Fingerprint size={30}/>
        <h2>Prove your passkey enrollment</h2>
        <p>Request a free signed credential from {location.host}. It proves that this account has a passkey. It makes no claim about your legal identity.</p>
        <div><button className="btn primary" disabled={pending} onClick={()=>run(async()=>{
          await command(endpoint+'enroll',{})
          await load()
        })}>Issue enrollment credential</button></div>
      </section>}
      {data.credentials.map(c=><section key={c.id} className="card stack">
        <div className="page-head"><h2><BadgeCheck size={20}/> {c.type===account?'Passkey enrollment':'Active enrollment'}</h2>
        <span className="badge">{c.revokedAt?'Revoked':!active(c)?'Expired':'Issued'}</span></div>
        <p className="muted">Issued {date(c.issuedAt)} · Expires {date(c.expiresAt)}</p>
        <details><summary>View signed claims</summary><pre>{JSON.stringify(parse(c.jwt.split('.')[1]),null,2)}</pre></details>
        <div className="row">
          <button className="btn small" disabled={pending} onClick={()=>run(async()=>{
            await verify(c)
            setNotice('Signature and status verified for '+c.id+' at '+date(new Date().toISOString())+'.')
          })}><ShieldCheck size={15}/>Verify</button>
          <button className="btn small" onClick={()=>save(c)}><Download size={15}/>Export JWT</button>
          {active(c)&&<button className="btn small danger" disabled={pending} onClick={()=>{
            if(window.confirm('Permanently revoke this credential and invalidate any claims that depend on it?'))run(async()=>{
              await command(endpoint+'revoke',{id:c.id})
              await load()
            })
          }}>Revoke</button>}
        </div>
      </section>)}
      {source&&!existing&&<section className="card stack">
        <h2>Active enrollment proof</h2>
        <p>Present your passkey enrollment to {location.host} for a fresh, 24-hour credential. The proof contains a pseudonymous subject identifier and omits your account name.</p>
        {q?.network==='zcash:mainnet'&&q.asset==='ZEC'?<><p>{price(q)} · Zcash mainnet</p>
          <p className="muted">Approve disclosure with your passkey. Payment requires a separate authorization and a wallet that supports shielded Ironwood payments.</p>
          <div><button className="btn" disabled={pending} onClick={()=>run(async()=>{
            await verify(source)
            await command(endpoint+'order',{credential:source.jwt})
            await load()
          })}>Present credential and request quote</button></div></>:<p className="muted">The issuer has not enabled Zcash payments.</p>}
      </section>}
      {data.orders.map(o=>{
        const terms=o.required.accepts[0]
        const state=stateOf(o)
        if(!supported(terms))return <section key={o.id} className="card stack"><h2>Unsupported payment order</h2><code>{o.id}</code><p>Contact the issuer if you already paid.</p></section>
        return <section className="card stack" key={o.id}>
          <div className="page-head"><h2><Wallet size={20}/> Active enrollment order</h2><span className="badge">{state}</span></div>
          <p>{price(terms)} · Zcash mainnet · x402 {state==='open'&&'· Expires '+date(o.expiresAt)}</p>
          <div className="dcxl-data">Order <code>{o.id}</code>Confirmations required <code>{terms.extra.confirmations}</code></div>
          {(o.receipt?.transaction||o.transaction)&&<p>Transaction <code>{o.receipt?.transaction||o.transaction}</code></p>}
          {state==='open'&&<>
            <p>Send a shielded Ironwood payment. Check that your wallet includes no transparent inputs or outputs, including change. The issuer can see your receipt and the amount paid.</p>
            <p>Send exactly {price(terms)} once, with the fee paid separately. No memo is required. If you already paid, submit the transaction ID below.</p>
            <div className="dcxl-data">Pay to <code>{terms.payTo}</code></div>
            <div className="row">
              <a className="btn" href={'zcash:'+terms.payTo+'?amount='+amount(terms)} onClick={e=>{
                if(stateOf(o)!=='open'){e.preventDefault();setError('Order expired. Do not send funds.')}
              }}>Open Zcash wallet</a>
              <button className="btn" disabled={pending} onClick={()=>run(async()=>{
                if(stateOf(o)!=='open')throw Error('Order expired. Do not send funds.')
                await navigator.clipboard.writeText(terms.payTo)
                setNotice('Address copied. Verify it in your wallet before sending.')
              })}>Copy address</button>
            </div>
            <form className="stack dcxl-reconcile" onSubmit={e=>{
              e.preventDefault()
              const transaction=String(new FormData(e.currentTarget).get('transaction')).trim().toLowerCase()
              run(()=>pay(o,transaction))
            }}>
              <label>Zcash transaction ID
                <input name="transaction" required pattern="[0-9a-fA-F]{64}" title="Enter 64 hexadecimal characters." autoComplete="off" spellCheck={false}/>
              </label>
              <div><button className="btn primary" disabled={pending}>Verify payment</button></div>
            </form>
            {o.agentToken&&<details><summary>Delegate to an x402 payment agent</summary>
              <p>Share this private grant only with a trusted agent. Leave maxFee blank to report an existing transaction. To authorize a wallet payment, set maxFee in zatoshis and verify the amount and address first. Never pay the same order yourself as well.</p>
              <code>POST {location.origin+endpoint+'pay/'+o.id}</code>
              <button className="btn small" onClick={()=>run(async()=>{
                const expiresAt=new Date(Math.min(Date.now()+900000,Date.parse(o.expiresAt))).toISOString()
                if(Date.parse(expiresAt)<Date.now()+45000)throw Error('This order is too close to expiry.')
                const grant={origin:location.origin,orderId:o.id,agentToken:o.agentToken,network:terms.network,
                  payTo:terms.payTo,maxAmount:terms.amount,maxFee:'',dcxNonce:terms.extra.dcxNonce,
                  minHeight:terms.extra.minHeight,confirmations:terms.extra.confirmations,expiresAt}
                await navigator.clipboard.writeText(JSON.stringify(grant,null,2))
                setNotice('Private grant copied. Keep the bearer token secret.')
              })}>Copy agent grant</button></details>}
          </>}
          {['uncertain','pending','expired'].includes(state)&&<form className="stack dcxl-reconcile" onSubmit={e=>{
            e.preventDefault()
            const transaction=String(new FormData(e.currentTarget).get('transaction')||'').trim().toLowerCase()
            run(async()=>{
              const result=await command(endpoint+'reconcile',{id:o.id,transaction})
              await load()
              if(result?.order?.status==='issued')setNotice('Payment confirmed. Your credential is available.')
            })
          }}>
            <h3>Check an existing payment</h3>
            <p>Do not pay again. Use your passkey to check this order on the network. If settlement is confirmed, the issuer can release your credential.</p>
            <label>Zcash transaction ID for reconciliation
              <input name="transaction" key={o.transaction} defaultValue={o.transaction||''} required pattern="[0-9a-fA-F]{64}" title="Enter 64 hexadecimal characters." autoComplete="off" spellCheck={false}/>
            </label>
            <div><button className="btn" disabled={pending}><Fingerprint size={16}/>Check settlement</button></div>
          </form>}
        </section>
      })}
    </>}
  </div>
}
