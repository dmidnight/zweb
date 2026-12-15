// Run one renewal tick under a trusted scheduler. No spending key or RPC in this process.
import {Database} from 'bun:sqlite'
import {createHash} from 'node:crypto'
import {spawnSync} from 'node:child_process'
import {closeSync,constants,fstatSync,lstatSync,mkdirSync,mkdtempSync,openSync,readFileSync,rmSync,writeFileSync} from 'node:fs'
import {homedir} from 'node:os'
import {join,isAbsolute} from 'node:path'
import {isDeepStrictEqual as same} from 'node:util'
import {externalWallet,type PaymentRequest,type Wallet} from '../apps/api/pay-agent.ts'
import {validAddress} from '../apps/console/src/uaddress.ts'

type Obj=Record<string,unknown>
type Row={invoice:string,receiver:string,terms:string,tx:string|null,until:number|null}
export type ConsentMessage=
  | {action:'head',journal:string}
  | {action:'approve',journal:string,intent:Obj}
  | {action:'commit',journal:string,previous:string,head:string,event:string}
export type HybridRenewal={
  binary:string,journal:string,controller:(message:ConsentMessage)=>unknown
}
type Options={wallet?:Wallet,hybrid?:HybridRenewal,request?:PaymentRequest,now?:()=>number,directory?:string,reconcile?:string}
const hash=(v:unknown)=>createHash('sha256').update(JSON.stringify(v)).digest('hex')
const hex=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)
const zats=(v:unknown):v is string=>typeof v==='string'&&/^[1-9][0-9]{0,15}$/.test(v)&&BigInt(v)<=2100000000000000n
const pos=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0
function check(v:unknown,msg:string):asserts v{if(!v)throw Error(msg)}
function obj(v:unknown):Obj{check(v&&typeof v==='object'&&!Array.isArray(v),'Invalid response');return v as Obj}
function time(v:unknown){
  check(typeof v==='string'&&v.endsWith('Z')&&Number.isFinite(Date.parse(v)),'Invalid timestamp')
  const ms=Date.parse(v)
  check(new Date(ms).toISOString()===v,'Noncanonical timestamp')
  return ms
}
function policy(raw:unknown){
  const {token,renewUrl,cycles,expiresAt,maxFee,plan}=obj(raw)
  check(same(raw,{token,renewUrl,cycles,expiresAt,maxFee,plan}),'Unknown grant terms')
  check(typeof renewUrl==='string'&&typeof token==='string'&&/^[\w-]{43}$/.test(token),'Invalid capability')
  const {origin,protocol,hostname}=new URL(renewUrl)
  check(renewUrl===origin+'/api/lease/renew'&&(protocol==='https:'||
    protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(hostname)),'Pin a secure provider')
  const {bytes,amount,days,confirmations,pool}=obj(plan)
  check(zats(maxFee)&&zats(amount)&&pos(bytes)&&pos(days)&&days<=365&&pool==='ironwood'&&
    pos(confirmations)&&confirmations>=10&&confirmations<=1000&&pos(cycles)&&cycles<=12,'Invalid renewal policy')
  const terms={bytes,amount,days,confirmations,pool}
  check(same(plan,terms),'Unknown lease terms')
  return {origin,renewUrl,token,maxFee,cycles,terms,deadline:time(expiresAt),period:days*86400000}
}
async function body(r:Response){
  const reader=r.body?.getReader()
  check(reader,'Missing response')
  let raw=Buffer.alloc(0)
  try{
    for(;;){
      const {done,value}=await reader.read()
      if(done)break
      check(value.length+raw.length<=32768,'Oversize response')
      raw=Buffer.concat([raw,value])
    }
    return obj(JSON.parse(raw.toString('utf8')))
  }finally{await reader.cancel().catch(()=>{})}
}
function header(response:Response,name:string){
  const text=response.headers.get(name)
  check(text&&text.length<=16384&&/^[A-Za-z0-9+/]+={0,2}$/.test(text),'Invalid x402 header')
  return obj(JSON.parse(Buffer.from(text,'base64').toString('utf8')))
}
function canonical(value:unknown):string{
  if(Array.isArray(value))return '['+value.map(canonical).join(',')+']'
  if(value!==null&&typeof value==='object')return '{'+Object.keys(value).sort()
    .map(k=>JSON.stringify(k)+':'+canonical(obj(value)[k])).join(',')+'}'
  check(value===null||typeof value==='boolean'||typeof value==='string'||Number.isSafeInteger(value),'Bad approval document')
  return JSON.stringify(value)
}
function invoke(file:string,args:string[],input?:string){
  check(isAbsolute(file),'Supply a trusted absolute executable')
  const result=spawnSync(file,args,{shell:false,env:{PATH:'/usr/bin:/bin'},encoding:'utf8',
    timeout:30000,killSignal:'SIGKILL',maxBuffer:2*1024*1024,stdio:['pipe','pipe','ignore'],input:input??''})
  check(!result.error&&result.status===0,'Hybrid consent declined or unavailable')
  return obj(JSON.parse(result.stdout))
}
const pin=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{96}$/.test(v)
async function consent(hybrid:HybridRenewal,directory:string,intent:Obj){
  const {binary,journal,controller}=hybrid
  const previous=obj(await controller({action:'head',journal})).head
  check(pin(previous),'Independent payment checkpoint required')
  const dir=mkdtempSync(join(directory,'approval-'))
  try{
    const save=(name:string,value:unknown)=>{
      const path=join(dir,name)
      writeFileSync(path,canonical(value),{mode:0o600,flag:'wx'})
      return path
    }
    const prepared=invoke(binary,['prepare',journal,previous,'payments.renew',save('payload',intent)])
    const path=save('intent',prepared)
    check(prepared.purpose==='payments.renew'&&same(obj(prepared.body).payload,intent)&&pos(prepared.expires),
      'Changed payment proposal')
    const expires=prepared.expires*1000
    const proofs=await controller({action:'approve',journal,intent:prepared})
    const applied=invoke(binary,['apply',journal,previous,path,save('proofs',proofs)])
    const {event,head}=applied
    check(applied.purpose==='payments.renew'&&same(applied.payload,intent)&&pin(event)&&pin(head)&&head!==previous,
      'Changed payment commitment')
    check(same(await controller({action:'commit',journal,previous,head,event}),{head}),
      'Independent payment checkpoint was not advanced')
    check(Date.now()<expires,'Hybrid payment authorization expired')
  }finally{rmSync(dir,{recursive:true,force:true})}
}
function hybridWallet(file:string){
  const raw=obj(JSON.parse(privateText(file)))
  const {wallet,binary,journal,controller}=raw
  check(typeof wallet==='string'&&typeof binary==='string'&&typeof journal==='string'&&
    typeof controller==='string'&&isAbsolute(controller)&&same(raw,{wallet,binary,journal,controller}),'Invalid hybrid configuration')
  return {wallet:externalWallet(wallet),hybrid:{binary,journal,controller:(msg:ConsentMessage)=>invoke(controller,[],canonical(msg))}}
}

export async function renew(raw:unknown,{wallet,hybrid,request=fetch,now=Date.now,
    directory=join(homedir(),'.zweb-renewals'),reconcile}:Options={}){
  const grant=policy(raw)
  const {origin,token,terms,maxFee,period,cycles,deadline}=grant
  check(deadline>now()&&deadline<=now()+period*(cycles+1)+60000,'Invalid grant lifetime')
  check(reconcile!==undefined?hex(reconcile)&&!wallet:typeof wallet==='function','Select a wallet or recover a known payment')
  const id=hash(token)
  check(isAbsolute(directory),'Use an absolute state directory')
  mkdirSync(directory,{mode:0o700,recursive:true})
  const info=lstatSync(directory)
  check(info.isDirectory()&&info.uid===process.getuid?.()&&!(info.mode&0o077),'Private journal required')
  const db=new Database(join(directory,'leases.sqlite'),{create:true,strict:true})
  async function post(url:string,payment?:unknown){
    return request(url,{method:'POST',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(45000),
      headers:{Origin:origin,Authorization:'Bearer '+token,'Content-Type':'application/json',
        ...(payment?{'PAYMENT-SIGNATURE':Buffer.from(JSON.stringify(payment)).toString('base64')}:{})},body:'{}'})
  }
  try{
    db.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, policy TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS orders(grant_id TEXT, cycle INTEGER, invoice TEXT UNIQUE,
        receiver TEXT UNIQUE, terms TEXT, tx TEXT UNIQUE, until INTEGER, receipt TEXT,
        PRIMARY KEY(grant_id,cycle));`)
    db.query('INSERT OR IGNORE INTO grants VALUES (?,?)').run(id,hash(grant))
    check(db.query<{policy:string},[string]>('SELECT policy FROM grants WHERE id=?').get(id)?.policy===hash(grant),
      'Policy changed. Review the grant.')
    // Pin the grant to one mode and journal even across failed signing attempts.
    // Recovery only resubmits evidence and never invokes the spending wallet.
    if(wallet){
      check(hybrid===undefined||(hybrid&&isAbsolute(hybrid.binary)&&isAbsolute(hybrid.journal)&&
        typeof hybrid.controller==='function'),'Invalid hybrid consent configuration')
      db.exec('CREATE TABLE IF NOT EXISTS consent(grant_id TEXT PRIMARY KEY,mode TEXT NOT NULL)')
      const mode=hybrid?hash(['hybrid/1',hybrid.journal]):'pilot'
      db.query('INSERT OR IGNORE INTO consent VALUES (?,?)').run(id,mode)
      check(db.query<{mode:string},[string]>('SELECT mode FROM consent WHERE grant_id=?').get(id)?.mode===mode,
        'Payment consent mode changed. Review the grant.')
    }
    const rows=db.query<Row,[string]>('SELECT invoice,receiver,terms,tx,until FROM orders WHERE grant_id=? ORDER BY cycle').all(id)
    const last=rows.at(-1)
    let tx=last?.until===null?last.tx:null
    let order:Obj
    if(last?.until===null){
      order=obj(JSON.parse(last.terms))
      check(tx||reconcile,'Uncertain wallet result. Recover the original transaction before retrying.')
    }else{
      check(!reconcile,'No interrupted payment')
      if(rows.length>=cycles)return {status:'complete'}
      if(last?.until&&now()<last.until-period/5)return {status:'waiting'}
      const offer=await post(grant.renewUrl)
      if(offer.status===409){await offer.body?.cancel();return {status:'not-due-or-blocked'}}
      check(offer.status===200,'Renewal unavailable or revoked')
      order=obj((await body(offer)).order)
      check(order.status==='open','Resolve previous invoice in the wallet')
    }
    const invoice=order.id
    check(typeof invoice==='string'&&/^[a-zA-Z0-9_-]{1,128}$/.test(invoice),'Invalid invoice')
    const url=origin+'/api/lease/pay/'+invoice
    const required=obj(order.required)
    check(required.x402Version===2&&obj(required.resource).url===url&&
      Array.isArray(required.accepts)&&required.accepts.length===1,'Mismatched provider or resource')
    const accepted=obj(required.accepts[0])
    const {scheme,network,amount,asset,payTo}=accepted
    const {lease,minHeight,confirmations,dcxNonce}=obj(accepted.extra)
    check(scheme==='exact-zec'&&network==='zcash:mainnet'&&asset==='ZEC'&&
      amount===terms.amount&&validAddress(payTo)&&payTo.startsWith('u1')&&accepted.maxTimeoutSeconds===900&&
      same(lease,terms)&&confirmations===terms.confirmations&&hex(dcxNonce)&&pos(minHeight)&&minHeight>=3428143,
      'Payment differs from approved lease')
    // Check the closed lease profile before presenting an intent.
    // Repeating unsupported terms in both responses cannot authorize them.
    const resource={url,description:'DWN storage lease',mimeType:'application/json'}
    check(same(required,{x402Version:2,resource,accepts:[{scheme,network,amount,asset,payTo,
      maxTimeoutSeconds:900,extra:{lease,minHeight,confirmations,dcxNonce}}]})&&minHeight<=2147483647,
      'Unsupported lease challenge')
    if(last?.until===null){
      check(last.invoice===invoice&&last.receiver===hash(payTo),'Journal does not match reserved invoice')
    }else{
      const quote=await post(url)
      check(quote.status===402&&same(header(quote,'PAYMENT-REQUIRED'),required)&&same(await body(quote),required),
        'Invoice changed or no longer open')
      const expiry=Math.min(time(order.expiresAt),deadline)
      check(expiry-now()>=45000&&time(order.expiresAt)-now()<=901000,'Quote outside payment window')
      const intent=Object.freeze({idempotencyKey:hash(['zweb.lease.v1',origin,invoice]),orchardOnly:true as const,
        pool:'ironwood' as const,network,payTo,amount,maxFee,dcxNonce,minHeight,confirmations,
        expiresAt:new Date(expiry).toISOString(),provider:origin,invoice,cycle:rows.length+1,cycles,lease:terms})
      if(hybrid)await consent(hybrid,directory,intent)
      check(wallet&&expiry-now()>=30000,'Wallet unavailable or quote expired')
      // Reserve a unique cycle and destination before crossing the external wallet boundary.
      check(db.query('INSERT OR IGNORE INTO orders VALUES(?,?,?,?,?,NULL,NULL,NULL)')
        .run(id,rows.length+1,invoice,hash(payTo),JSON.stringify(order)).changes===1,'Already reserved or reused invoice')
      const result=obj(await wallet(intent))
      check(result.orchardOnly===true&&result.pool==='ironwood'&&hex(result.transaction)&&zats(result.fee)&&
        BigInt(result.fee)<=BigInt(maxFee),'Uncertain wallet outcome')
      tx=result.transaction
    }
    check(!tx||!reconcile||tx===reconcile,'Conflicting transaction')
    tx=tx??reconcile??null
    check(hex(tx),'Missing transaction')
    db.query('UPDATE orders SET tx=? WHERE invoice=? AND tx IS NULL').run(tx,invoice)
    check(db.query<{tx:string},[string]>('SELECT tx FROM orders WHERE invoice=?').get(invoice)?.tx===tx,
      'Transaction conflict')
    const res=await post(url,{x402Version:2,resource:required.resource,accepted,payload:{transaction:tx}})
    const result=await body(res)
    if(res.status===202&&result.status==='pending')return {status:'pending'}
    check(res.status===200&&result.status==='paid','Payment unresolved. Do not resend.')
    const receipt=header(res,'PAYMENT-RESPONSE')
    const start=time(receipt.startsAt),until=time(receipt.expiresAt)
    const previous=last?.until===null?rows.at(-2):last
    check(same(receipt,result.receipt)&&receipt.invoice===invoice&&receipt.success===true&&receipt.amount===amount&&
      receipt.network===network&&receipt.transaction===tx&&pos(receipt.height)&&receipt.height>=minHeight&&
      hex(receipt.blockHash)&&pos(receipt.confirmations)&&receipt.confirmations>=confirmations&&
      receipt.bytes===terms.bytes&&until-start===period&&start>=(previous?.until??0)&&start>=time(order.expiresAt)-960000,
      'Invalid lease settlement')
    // Another worker may already have recorded this payment. Return success
    // only for an identical decision, never a different expiry or chain proof.
    const written=db.query('UPDATE orders SET until=?,receipt=? WHERE invoice=? AND tx=? AND until IS NULL')
      .run(until,JSON.stringify(receipt),invoice,tx)
    if(written.changes===0){
      const stored=db.query<{receipt:string},[string,string]>('SELECT receipt FROM orders WHERE invoice=? AND tx=?').get(invoice,tx)
      check(stored?.receipt&&same(JSON.parse(stored.receipt),receipt),'Conflicting settlement receipt')
    }
    return {status:'paid',expiresAt:receipt.expiresAt}
  }finally{db.close()}
}
function privateText(file:string){
  check(isAbsolute(file),'Absolute file required')
  const fd=openSync(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const s=fstatSync(fd)
    check(s.isFile()&&s.uid===process.getuid?.()&&!(s.mode&0o077)&&s.size<=8192&&s.nlink===1,'Private file required')
    return readFileSync(fd,'utf8').trim()
  }finally{closeSync(fd)}
}
// One foreground process per grant. No scheduled jobs or services are installed.
// A failed or ambiguous submission ends the loop and needs reconciliation.
export async function schedule(tick:()=>Promise<{status:string}>,sleep:(ms:number)=>Promise<unknown>){
  for(;;){
    const result=await tick()
    if(result.status==='complete')return
    check(['paid','waiting','pending','not-due-or-blocked'].includes(result.status),'Unexpected lease state')
    await sleep(result.status==='pending'?120000:900000)
  }
}
if(import.meta.main){
  try{
    const watch=Bun.argv[2]==='--watch'
    const [flag,file,mode,arg,...extra]=Bun.argv.slice(watch?3:2)
    check(!watch||mode==='--wallet'||mode==='--hybrid-wallet','Reconciliation is single-use')
    check(flag==='--grant'&&file&&arg&&!extra.length&&(mode==='--wallet'||mode==='--hybrid-wallet'||mode==='--recover-tx-file'),'Invalid arguments')
    const grant=JSON.parse(privateText(file))
    const options=mode==='--hybrid-wallet'?hybridWallet(arg):mode==='--wallet'?{wallet:externalWallet(arg)}:{reconcile:privateText(arg)}
    const tick=async()=>{
      const result=await renew(grant,options)
      console.log(JSON.stringify(result))
      return result
    }
    if(watch)await schedule(tick,ms=>Bun.sleep(ms))
    else await tick()
  }catch{
    console.error('Lease renewal stopped. Inspect the grant, wallet history and provider before retrying. Never resend an uncertain payment.')
    process.exitCode=1
  }
}
