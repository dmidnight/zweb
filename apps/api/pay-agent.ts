import {spawn} from 'node:child_process'
import {createHash} from 'node:crypto'
import {lstatSync,mkdirSync} from 'node:fs'
import {homedir} from 'node:os'
import {isAbsolute,join} from 'node:path'
import {Database} from 'bun:sqlite'
import {isDeepStrictEqual} from 'node:util'
import {validAddress} from '../console/src/uaddress.ts'

export interface PaymentIntent {
  readonly orchardOnly:true
  readonly pool:'ironwood'
  readonly idempotencyKey:string
  readonly network:'zcash:mainnet'
  readonly payTo:string
  readonly amount:string
  readonly maxFee:string
  readonly expiresAt:string
  readonly dcxNonce:string
  readonly minHeight:number
  readonly confirmations:number
}
export type Wallet = (intent:PaymentIntent)=>unknown
export type PaymentRequest = (url:string,options:RequestInit & {headers:Record<string,string>})=>Response | Promise<Response>
interface PaymentOptions {
  wallet?:Wallet
  transaction?:string
  request?:PaymentRequest
  now?:()=>number
  directory?:string
}
type JsonObject=Record<string,unknown>
function object(value:unknown):JsonObject{
  check(!!value&&typeof value==='object'&&!Array.isArray(value),'Expected an object')
  return value as JsonObject
}
const positive=(n:unknown):n is number=>typeof n==='number'&&Number.isSafeInteger(n)&&n>0
const hex=(v:unknown):v is string=>typeof v==='string' && /^[a-fA-F0-9]{64}$/.test(v)
const zats=(v:unknown):v is string=>typeof v==='string' && /^[1-9][0-9]{0,15}$/.test(v) && BigInt(v)<=2100000000000000n
const hash=(v:unknown)=>createHash('sha256').update(JSON.stringify(v)).digest('hex')
function check(value:unknown,message:string):asserts value {
  if(!value) throw Error(message)
}

function validate(grant:JsonObject,now:number,spend:boolean) {
  const {origin,orderId,agentToken,payTo,maxAmount,maxFee,expiresAt,dcxNonce,network,minHeight,confirmations}=grant
  check(typeof origin==='string','Invalid origin')
  let url
  try { url=new URL(origin) } catch { throw Error('Invalid origin') }
  check(url.origin===origin && (url.protocol==='https:' ||
    (url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname))), 'Pin an HTTPS origin or loopback')
  check(typeof orderId==='string' && /^[a-zA-Z0-9_-]{1,128}$/.test(orderId),'Missing exchange ID')
  check(typeof agentToken==='string' && /^[a-zA-Z0-9_-]{43}$/.test(agentToken),'Invalid capability')
  check(typeof payTo==='string' && payTo.startsWith('u1') && validAddress(payTo) && zats(maxAmount),'Invalid ZEC recipient or cap')
  check(!spend || zats(maxFee),'Set a positive fee cap in zatoshis')
  check(hex(dcxNonce),'Missing exchange nonce')
  check(network==='zcash:mainnet','Unsupported network')
  check(positive(minHeight)&&positive(confirmations)&&confirmations>=10&&confirmations<=1000,'Invalid chain policy')
  check(typeof expiresAt==='string','Invalid expiry')
  const deadline=Date.parse(expiresAt)
  check(typeof expiresAt==='string' && expiresAt.endsWith('Z') &&
    deadline-now>=45000 && deadline-now<=900000,'Grant expiry must be 45–900 seconds away')
  return {origin,orderId,agentToken,payTo,maxAmount,maxFee:typeof maxFee==='string'?maxFee:'',expiresAt,dcxNonce,network,minHeight,confirmations,deadline} as const
}

function decode(response:Response,header:string) {
  const encoded=response.headers.get(header)
  check(encoded&&encoded.length<=16384&&/^[a-zA-Z0-9+/]+={0,2}$/.test(encoded),'Missing or malformed '+header)
  try { return object(JSON.parse(Buffer.from(encoded,'base64').toString('utf8'))) }
  catch { throw Error('Invalid '+header) }
}

// Commit before invoking any wallet. An interrupted invocation can only
// recover via a known txid. No time-based unlocking or automatic resends.
async function fencedPayment(directory:string,intent:PaymentIntent,wallet:Wallet|undefined,txid:string|undefined,now:()=>number) {
  check(isAbsolute(directory),'Supply an absolute private state directory')
  mkdirSync(directory,{recursive:true,mode:0o700})
  const stat=lstatSync(directory)
  check(stat.isDirectory() && stat.uid===process.getuid?.() && !(stat.mode&0o077),'Agent directory must be private')
  const db=new Database(join(directory,'orders.sqlite'),{create:true,strict:true})
  try{
    db.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS orders (
        id TEXT PRIMARY KEY, recipient TEXT UNIQUE NOT NULL,
        terms TEXT NOT NULL, txid TEXT UNIQUE
      )`)
    const {idempotencyKey:id,payTo,amount,dcxNonce,minHeight,confirmations}=intent
    const terms=hash([payTo,amount,dcxNonce,minHeight,confirmations])
    const inserted=db.prepare('INSERT OR IGNORE INTO orders VALUES (?,?,?,NULL)').run(id,hash(payTo),terms).changes
    const read=()=>db.query<{terms:string,txid:string|null},[string]>('SELECT terms,txid FROM orders WHERE id=?').get(id)
    const row=read()
    check(row?.terms===terms,'Recipient reused or changed order terms')
    if(row.txid){
      check(!txid||txid===row.txid,'Different transaction already recorded')
      return row.txid
    }
    if(!txid){
      check(inserted===1,'Payment may have been sent. Recover the transaction ID from the wallet.')
      check(Date.parse(intent.expiresAt)-now()>=30000,'Too close to expiry')
      check(wallet,'Missing wallet')
      const result=object(await wallet(intent))
      check(result?.orchardOnly===true && result.pool==='ironwood' && hex(result.transaction) && zats(result.fee) && BigInt(result.fee)<=BigInt(intent.maxFee),
        'Wallet did not return a valid transaction and fee')
      txid=result.transaction.toLowerCase()
    }
    db.prepare('UPDATE orders SET txid=? WHERE id=? AND txid IS NULL').run(txid,id)
    check(read()?.txid===txid,'Conflicting transaction')
    return txid
  }finally{db.close()}
}

export async function payOrder(policy:unknown,{wallet,transaction,request=fetch,now=Date.now,
    directory=join(homedir(),'.web5-zec-agent')}:PaymentOptions={}) {
  const manual=transaction!==undefined
  check(manual?hex(transaction)&&!wallet:typeof wallet==='function','Specify either a transaction ID or a wallet')
  const grant=validate(object(structuredClone(policy)),now(),!manual)
  const {deadline}=grant
  const url=grant.origin+'/api/dcx/pay/'+grant.orderId
  const post=(signature?:string)=>request(url,{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(signature?45000:10000),
    headers:{'Content-Type':'application/json',Origin:grant.origin,Authorization:'Bearer '+grant.agentToken,
      ...(signature?{'PAYMENT-SIGNATURE':signature}:{})},
    body:'{}'
  })
  const quote=await post()
  if(quote.status===200||quote.status===202) {
    const result=object(object(await quote.json()).order)
    const status=quote.status===200?'issued':'pending'
    check(result.id===grant.orderId && result.status===status,'Unexpected prior result')
    return {orderId:grant.orderId,status:status==='issued'?'already-issued':'pending'}
  }
  check(quote.status===402,'Order unavailable. Inspect its status before proceeding.')
  const required=decode(quote,'PAYMENT-REQUIRED')
  await quote.body?.cancel()
  check(required.x402Version===2 && object(required.resource).url===url && Array.isArray(required.accepts) &&
    required.accepts.length===1,'Unexpected payment resource')
  const accepted=object(required.accepts[0])
  const {scheme,network,asset,payTo,amount}=accepted
  const extra=object(accepted.extra)
  check(scheme==='exact-zec'&&network===grant.network&&asset==='ZEC'&&payTo===grant.payTo&&
    zats(amount)&&BigInt(amount)<=BigInt(grant.maxAmount)&&extra?.dcxNonce===grant.dcxNonce&&
    extra.minHeight===grant.minHeight&&extra.confirmations===grant.confirmations&&accepted.maxTimeoutSeconds===900,
    'Payment terms differ from grant')
  const {origin,orderId,expiresAt,dcxNonce,maxFee,minHeight,confirmations}=grant
  const intent=Object.freeze({orchardOnly:true,pool:'ironwood',idempotencyKey:hash([network,origin,orderId]),network,payTo,amount,
    maxFee,expiresAt,dcxNonce,minHeight,confirmations})
  try{
    transaction=await fencedPayment(directory,intent,wallet,transaction?.toLowerCase(),now)
    check(now()<deadline,'Expired grant')
    const payment={x402Version:2,resource:required.resource,accepted,payload:{transaction}}
    const response=await post(Buffer.from(JSON.stringify(payment)).toString('base64'))
    if(response.status===202){
      const result=object(object(await response.json()).order)
      check(result.id===orderId&&result.status==='pending','Unrecognized pending order')
      return {orderId,status:'pending',transaction}
    }
    check(response.status===200,'Settlement incomplete')
    const receipt=decode(response,'PAYMENT-RESPONSE')
    const order=object(object(await response.json()).order)
    check(order?.id===orderId && order.status==='issued' && receipt.success===true &&
      receipt.network===network && receipt.amount===amount && receipt.transaction===transaction &&
      positive(receipt.confirmations) && receipt.confirmations>=confirmations &&
      positive(receipt.height) && receipt.height>=minHeight && hex(receipt.blockHash) &&
      isDeepStrictEqual(receipt,order.receipt),'Unexpected receipt')
    return {orderId,status:'issued',receipt}
  }catch{
    throw Error('Payment outcome uncertain. Do not send again. Reconcile with the issuer and wallet.')
  }
}

export function externalWallet(file:string):Wallet {
  check(isAbsolute(file),'Supply an absolute path to a trusted wallet executable')
  return intent=>new Promise((resolve,reject)=>{
    const proc=spawn(file,[],{shell:false,env:{PATH:'/usr/bin:/bin'},stdio:['pipe','pipe','ignore'],
      timeout:30000,killSignal:'SIGKILL'})
    const fail=()=>reject(Error('Wallet unavailable or declined'))
    let out=''
    proc.on('error',fail)
    proc.stdin.on('error',fail)
    proc.stdout.on('data',chunk=>{
      out+=chunk.toString('utf8')
      if(out.length>1024){proc.kill('SIGKILL');fail()}
    })
    proc.on('close',code=>{
      if(code!==0)return fail()
      try {resolve(JSON.parse(out))}catch{fail()}
    })
    proc.stdin.end(JSON.stringify(intent)+'\n')
  })
}

if(import.meta.main) {
  try {
    const [mode,value]=process.argv.slice(2)
    check(mode==='--wallet'&&process.argv.length===4 || mode==='--txid'&&process.argv.length===3,
      'Usage: bun apps/api/pay-agent.ts (--wallet /absolute/path | --txid) < grant.json')
    let input=''
    for await(const chunk of process.stdin) {
      input+=chunk
      check(input.length<8192,'Oversized policy')
    }
    let grant
    try { grant=object(JSON.parse(input)) } catch { throw Error('Expected a JSON policy on stdin') }
    check(mode!=='--wallet'||grant.transaction===undefined,'An existing transaction must use --txid')
    check(mode!=='--txid'||hex(grant.transaction),'Expected a transaction ID')
    const options=mode==='--wallet'?{wallet:externalWallet(value??'')}:{transaction:String(grant.transaction)}
    console.log(JSON.stringify(await payOrder(grant,options)))
  } catch(error) {
    console.error(error instanceof Error?error.message:'Payment failed')
    process.exitCode=1
  }
}
