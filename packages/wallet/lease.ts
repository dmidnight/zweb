// A storage lease authorizes capacity at one selected provider. Spending
// remains under the control of a separate shielded wallet.
import {fingerprint} from '../dwn/index.ts'
import {hash} from '../kernel/index.ts'
import {decode,deviceKey,encode,sign,verifyAuthority,type Authority,type Service} from './authority.ts'
import {info} from './provider.ts'
import {validAddress} from './uaddress.ts'
import {post} from './wire.ts'

type Body=Record<string,unknown>
type Action='status'|'order'|'grant'|'revoke'|'correct'|'pay'
type Wallet={did:string,authority:Authority,seed:Uint8Array,locked:boolean,confirm:(reason:string)=>Promise<void>}
export type Plan={bytes:number,days:number,amount:string,pool:string,confirmations:number}
type Offer={asset:string,scheme:string,network:string,payTo:string,amount:string,maxTimeoutSeconds:number,
  extra:{confirmations:number,minHeight:number,dcxNonce:string,lease:Plan}}
export type Challenge={x402Version:number,accepts:[Offer],resource:{url:string,description:string,mimeType:string}}
export type Order={id:string,status:'open'|'pending',transaction?:string,required:Challenge,expiresAt:string}
export type Grant={token:string,renewUrl:string,cycles:number,plan:Plan,expiresAt:string}
export type SelfHosted={storageMode:'self-hosted',usedBytes:number,quotaBytes:null,lastReceipt:object|null}
export type LeaseState={
  storageMode:'hosted',usedBytes:number,active:boolean,quotaBytes:number,freeBytes:number,expiresAt:string|null,
  plan:Plan|null,order:Order|null,expiredOrder?:Order|null,lastReceipt:object|null,
  renewal:{remaining:number,expiresAt:string,amount:string}|null
}
function check(value:unknown,message='Invalid provider lease response.'):asserts value{
  if(!value)throw Error(message)
}
const object=(v:unknown):v is Body=>v!==null&&typeof v==='object'&&!Array.isArray(v)
const integer=(v:unknown,min=0,max=Number.MAX_SAFE_INTEGER):v is number=>
  typeof v==='number'&&Number.isSafeInteger(v)&&v>=min&&v<=max
const amount=(v:unknown):v is string=>typeof v==='string'&&/^[1-9]\d{0,15}$/.test(v)&&BigInt(v)<=2100000000000000n
const digest=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)
const timestamp=(v:unknown):v is string=>typeof v==='string'&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v
const day=86_400_000
export function supported(v:unknown):v is Plan{
  return object(v)&&Object.keys(v).length===5&&v.pool==='ironwood'&&amount(v.amount)&&
    integer(v.days,1,365)&&integer(v.bytes,1)&&integer(v.confirmations,10,1000)
}
export function terms(order:Order,plan:Plan|null,origin:string):Offer|undefined{
  if(!supported(plan)||!object(order)||typeof order.id!=='string'||!/^[a-zA-Z0-9_-]{1,128}$/.test(order.id)||
    !timestamp(order.expiresAt)||Date.parse(order.expiresAt)>Date.now()+900000+120000||
    !(order.status==='pending'?digest(order.transaction):order.status==='open'&&order.transaction===undefined))return
  const offer=order.required?.accepts?.[0]
  const extra=offer?.extra
  if(!validAddress(offer?.payTo)||!integer(extra?.minHeight,3_428_143)||!digest(extra?.dcxNonce))return
  // Match the complete canonical challenge, including any unrecognized fields.
  const expected:Challenge={x402Version:2,resource:{url:origin+'/api/lease/pay/'+order.id,
    description:'DWN storage lease',mimeType:'application/json'},
    accepts:[{scheme:'exact-zec',network:'zcash:mainnet',asset:'ZEC',amount:plan.amount,payTo:offer.payTo,
      maxTimeoutSeconds:900,extra:{confirmations:plan.confirmations,minHeight:extra.minHeight,
        dcxNonce:extra.dcxNonce,lease:plan}}]}
  if(hash(expected)===hash(order.required))return offer
}

function state(data:Body,origin:string):LeaseState|SelfHosted {
  check(integer(data.usedBytes)&&(data.lastReceipt===null||object(data.lastReceipt)))
  if(data.storageMode==='self-hosted'){
    check(data.quotaBytes===null)
    return data as SelfHosted
  }
  const {active,renewal,plan,order,expiredOrder}=data
  check(data.storageMode==='hosted'&&typeof active==='boolean'&&integer(data.quotaBytes)&&integer(data.freeBytes)&&
    (timestamp(data.expiresAt)||!active&&data.expiresAt===null)&&(plan===null||supported(plan)))
  check(renewal===null||object(renewal)&&integer(renewal.remaining,1,12)&&timestamp(renewal.expiresAt)&&amount(renewal.amount))
  check('order' in data&&'expiredOrder' in data&&!(order&&expiredOrder))
  for(const item of [order,expiredOrder]){
    if(item===null||item===undefined)continue
    check(object(item)&&terms(item as Order,plan,origin),'Invalid or changed lease invoice. Do not send funds.')
  }
  return data as LeaseState
}

function verifyPayment(reply:Body,order:Order,offer:Offer,transaction:string) {
  if(reply.status==='pending')return {status:'pending' as const}
  const r=reply.receipt,plan=offer.extra.lease
  check(reply.status==='paid'&&object(r)&&r.success===true&&r.network===offer.network&&
    r.invoice===order.id&&r.transaction===transaction&&r.amount===offer.amount&&r.bytes===plan.bytes&&
    digest(r.blockHash)&&integer(r.height,offer.extra.minHeight)&&integer(r.confirmations,plan.confirmations)&&
    timestamp(r.startsAt)&&timestamp(r.expiresAt)&&Date.parse(r.expiresAt)-Date.parse(r.startsAt)===plan.days*day,
    'The provider did not return a matching receipt. Do not pay again.')
  return {status:'paid' as const,receipt:r}
}

export function leaseClient(wallet:Wallet,service:Service,signal?:AbortSignal){
  const {origin,pin}=service
  const authority=wallet.authority
  function current(){
    signal?.throwIfAborted()
    check(!wallet.locked&&wallet.authority===authority,'Wallet changed. Reopen the provider plan.')
  }
  async function request(action:Action,body:Body,consent?:string){
    current()
    const history=structuredClone(authority)
    const {policy,digest}=verifyAuthority(history)
    const {did,head}=policy,device=deviceKey(wallet.seed)
    check(did===wallet.did&&policy.services.some(s=>s.origin===origin&&s.pin===pin),
      'Select a verified provider in this wallet first.')
    check(policy.devices.some(d=>d.key===device&&d.rights.includes('admin')),'An administrator must manage this lease.')
    const scope=await info(origin,signal)
    check(fingerprint(scope.publicKeyJwk)===pin,'Storage provider signing key changed.')
    current()
    const route=`lease/${action}` as const
    if(consent)await wallet.confirm(consent+' at '+origin+' for '+did+' ('+hash([digest,route,body])+')')
    current()
    check(deviceKey(wallet.seed)===device&&hash(authority.events.at(-1))===digest,'Wallet signer changed.')
    const at=Date.now(),nonce=encode(crypto.getRandomValues(new Uint8Array(32)))
    const signature=sign(wallet.seed,['zweb.dwn.request/1',did,head,digest,device,origin,pin,route,at,nonce,hash(body)])
    const data=await post(origin,route,{authority:history,device,at,nonce,signature,body},signal)
    current()
    return data
  }

  // Check an open invoice against its x402 challenge before showing any
  // destination, then again when processing an externally broadcast proof.
  async function poll(order:Order){
    try{
      return await request('pay',{id:order.id})
    }catch(error){
      if(!(error instanceof Error&&'status' in error&&error.status===402&&'data' in error))throw error
      check(!order.transaction&&Date.parse(order.expiresAt)>Date.now()&&hash(error.data)===hash(order.required),
        'Payment terms changed. Check the original invoice. Do not pay twice.')
    }
  }
  return {
    async status(){
      const data=state(await request('status',{}),origin)
      if(data.storageMode==='hosted'&&data.order?.status==='open'&&!data.renewal&&Date.parse(data.order.expiresAt)>Date.now()){
        check(!await poll(data.order),'Invoice already submitted. Refresh the plan. Do not pay again.')
      }
      return data
    },
    async order(input:Plan){
      const plan=structuredClone(input)
      check(supported(plan))
      const {order}=await request('order',{plan},'Request a storage invoice for '+plan.amount+' zatoshis')
      check(object(order)&&terms(order as Order,plan,origin),'The provider returned unexpected terms. Do not pay.')
      return {order:order as Order}
    },
    async grant(input:Plan,cycles:number){
      const plan=structuredClone(input)
      check(supported(plan)&&integer(cycles,1,12))
      const grant=await request('grant',{plan,cycles},'Authorize '+cycles+' renewals of '+plan.amount+' zatoshis each')
      check(typeof grant.token==='string'&&grant.renewUrl===origin+'/api/lease/renew'&&grant.cycles===cycles&&
        hash(grant.plan)===hash(plan)&&timestamp(grant.expiresAt)&&Date.parse(grant.expiresAt)>Date.now()&&
        Date.parse(grant.expiresAt)<=Date.now()+(cycles+1)*day*plan.days+120000,
        'Invalid renewal grant. Revoke agent access and try again.')
      decode(grant.token,32)
      // A grant may be copied to a renewal client. Never export extra fields.
      return {token:grant.token,renewUrl:grant.renewUrl,cycles,plan,expiresAt:grant.expiresAt}
    },
    async revoke(){
      const reply=await request('revoke',{},'Revoke the storage renewal grant')
      check(reply.revoked===true)
      return {revoked:true}
    },
    async pay(input:Order,plan:Plan,transaction:string){
      const order=structuredClone(input)
      const offer=terms(order,plan,origin)
      check(offer&&digest(transaction),'Check the invoice and shielded payment transaction ID.')
      const id=order.id
      if(order.transaction?order.transaction!==transaction:Date.parse(order.expiresAt)<=Date.now()){
        const corrected=await request('correct',{id,transaction},'Reconcile the submitted payment for invoice '+id)
        check(object(corrected.order)&&corrected.order.id===id&&corrected.order.transaction===transaction&&
          hash(corrected.order.required)===hash(order.required),'Could not reconcile that transaction. Do not pay again.')
      }
      // On an uncertain submission, ask the same provider for its original
      // invoice before sending any proof. Never broadcast or repeat spending.
      let reply=await poll(order)
      if(!reply){
        const payment={x402Version:2,resource:order.required.resource,accepted:offer,payload:{transaction}}
        reply=await request('pay',{id,payment},'Submit payment evidence for invoice '+id)
      }
      return verifyPayment(reply,order,offer,transaction)
    }
  }
}
