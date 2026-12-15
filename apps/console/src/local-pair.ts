// Cross-application device enrollment. An invitation pins its intended DID,
// existing authorizer and policy. The relay sees only two random slot labels,
// expirations and ciphertext. Neither device needs the other's web session.
import {hmac} from '@noble/hashes/hmac'
import {sha384} from '@noble/hashes/sha512'
import {verify as verifyHistory} from '../../../packages/identity/index.ts'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import * as kem from '../../../packages/kem/index.ts'
import {
  admin,advance,decode,deviceKey,encode,sign,validOrigin,verify,verifyAuthority,
  type Authority,type Policy
} from '../../../packages/wallet/authority.ts'
import * as directory from '../../../packages/wallet/directory.ts'
import * as relay from '../../../packages/wallet/relay.ts'
import type {Wallet} from './local-vault'

type Raw=Uint8Array<ArrayBuffer>
type Invitation={
  profile:'zweb.pair/1',did:string,head:string,policy:string,issuer:string,
  relay:string,gateway:string|null,descriptor:string|null,expires:number,secret:string
}
type Request={key:string,recipient:string,signature:string}
type Grant={authority:Authority,signature:string}
const life=300_000
const encapsulationBytes=1088
const requestLimit=16*1024
const grantLimit=6.5*1024*1024
const utf8=new TextDecoder('utf-8',{fatal:true})
const random=(n:number)=>crypto.getRandomValues(new Uint8Array(n))

function check(ok:unknown,message='Invalid device invitation. Start pairing again.'):asserts ok {
  if(!ok)throw Error(message)
}
function exact(value:unknown,keys:string[]){
  check(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&
    keys.every(key=>Object.hasOwn(value,key)))
}
function digest(value:unknown) {
  return typeof value==='string'&&/^sha256:[a-f0-9]{64}$/.test(value)
}
function fresh(expires:number,signal?:AbortSignal) {
  signal?.throwIfAborted()
  const now=Date.now()
  check(Number.isSafeInteger(expires)&&expires>now&&expires<=now+life+30_000,
    'The device invitation has expired or the device clocks differ. Start again.')
}
function parseJSON(value:string){
  // Do not propagate syntax errors that may contain part of a secret.
  try{return JSON.parse(value)}catch{throw Error('Invalid device invitation or message.')}
}

// Pure parsing for preview. Never follow a URL or send anything to a relay
// or public gateway before the user has checked the indicated destinations.
export function parseInvitation(text:string):Invitation {
  check(typeof text==='string'&&text.length<=800&&new TextEncoder().encode(text).length<=800)
  const item:Invitation=parseJSON(text)
  check(item&&item.profile==='zweb.pair/1')
  const {profile,did,head,policy,issuer,relay,gateway,descriptor,expires,secret}=item
  check(JSON.stringify({profile,did,head,policy,issuer,relay,gateway,descriptor,expires,secret})===text)
  check(typeof did==='string'&&/^did:zweb:solo:I[A-P][A-Za-z0-9_-]{42}$/.test(did)&&
    typeof head==='string'&&/^I[A-P][A-Za-z0-9_-]{42}$/.test(head)&&digest(policy)&&digest(issuer))
  check(validOrigin(relay)&&(gateway===null&&descriptor===null||validOrigin(gateway)&&digest(descriptor)))
  fresh(expires)
  const raw=decode(secret,32)
  try{check(raw.some(Boolean))}finally{raw.fill(0)}
  return item
}
function slot(ticket:Invitation,packet?:Request){
  return packet?hash(['zweb.pair.slot/1','grant',ticket,hash(packet)]):
    hash(['zweb.pair.slot/1','request',ticket])
}
function comparison(ticket:Invitation,packet:Request){
  const key=decode(ticket.secret,32)
  try{
    const mac=hmac(sha384,key,bytes(['zweb.pair.compare/1',hash(ticket),hash(packet)]))
    let digits=0
    for(let i=0;i<6;i++)digits=digits*256+mac[i]
    mac.fill(0)
    return String(digits%100_000_000).padStart(8,'0')
  }finally{key.fill(0)}
}
function join(...parts:Raw[]){
  const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0))
  let at=0
  for(const p of parts){out.set(p,at);at+=p.length}
  return out
}
function canonicalJSON<T>(data:Raw):T{
  const object=parseJSON(utf8.decode(data))
  const canonical=bytes(object)
  check(canonical.length===data.length&&data.every((x,i)=>canonical[i]===x))
  return object
}

// Request keys derive from the 256-bit QR secret. Grant keys additionally
// require the fresh ML-KEM shared secret. The authenticated data commits
// to the entire invitation and a separate domain for each direction.
async function crypt(mode:'open'|'seal',ticket:Invitation,payload:Raw,
  grant?:{packet:Request,encapsulation:Raw,shared:Raw}):Promise<Raw>{
  const aad=bytes(grant
    ?['zweb.pair.box/1',hash(ticket),hash(grant.packet),encode(grant.encapsulation)]
    :['zweb.pair.message/1',hash(ticket)])
  const iv=mode==='seal'?random(12):payload.subarray(0,12)
  const secret=decode(ticket.secret,32)
  try {
    const raw=await crypto.subtle.importKey('raw',grant?.shared??secret,'HKDF',false,['deriveKey'])
    const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',
      salt:grant?secret:iv,info:await crypto.subtle.digest('SHA-384',aad)},raw,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt'])
    const params={name:'AES-GCM',iv,additionalData:aad}
    if(mode==='seal')return join(iv,new Uint8Array(await crypto.subtle.encrypt(params,key,payload)))
    return new Uint8Array(await crypto.subtle.decrypt(params,key,payload.subarray(12)))
  }catch{throw Error('Could not authenticate the device link. Start pairing again.')}
  finally{secret.fill(0)}
}

function requestProof(ticket:Invitation,key:string,recipient:string){
  return ['zweb.pair.request/1',hash(ticket),key,recipient]
}
async function readRequest(ticket:Invitation,data:Raw){
  check(data.length>28&&data.length<=requestLimit)
  const raw=await crypt('open',ticket,data)
  try{
    const packet=canonicalJSON<Request>(raw)
    exact(packet,['key','recipient','signature'])
    const {key,recipient,signature}=packet
    check(kem.valid(decode(recipient,1184))&&verify(key,requestProof(ticket,key,recipient),signature),
      'Invalid signing key or recipient proof.')
    return packet
  }finally{raw.fill(0)}
}
function grantProof(ticket:Invitation,packet:Request,encapsulation:Raw,authority:Authority,files:Raw){
  return ['zweb.pair.grant/1',hash(ticket),hash(packet),encode(encapsulation),hash(authority),encode(sha384(files))]
}

async function sealGrant(wallet:Wallet,ticket:Invitation,packet:Request,authority:Authority){
  check(wallet.files.length===32&&wallet.files.some(Boolean),'Unlock the wallet before pairing.')
  const {ciphertext:encapsulation,shared}=kem.encapsulate(decode(packet.recipient,1184))
  try{
    const signature=sign(wallet.seed,grantProof(ticket,packet,encapsulation,authority,wallet.files))
    // Keep the file key in a mutable byte array and out of JSON strings.
    const data=join(wallet.files,bytes({authority,signature}))
    try{
      const wire=join(encapsulation,await crypt('seal',ticket,data,{packet,encapsulation,shared}))
      check(wire.length<=grantLimit,'This authority is too large for the selected relay.')
      return encode(wire)
    }finally{data.fill(0)}
  }finally{shared.fill(0)}
}

async function openGrant(ticket:Invitation,packet:Request,seed:Raw,wire:Raw,publication?:directory.Resolution){
  check(wire.length>encapsulationBytes+60&&wire.length<=grantLimit)
  const encapsulation=wire.subarray(0,encapsulationBytes)
  const shared=kem.decapsulate(seed,encapsulation)
  try{
    const raw=await crypt('open',ticket,wire.subarray(encapsulationBytes),{packet,encapsulation,shared})
    try{
      const files=raw.subarray(0,32)
      const grant=canonicalJSON<Grant>(raw.subarray(32))
      exact(grant,['authority','signature'])
      const {authority,signature}=grant
      const {policy}=verifyAuthority(authority)
      const parent=authority.events.at(-2)?.body
      check(parent&&ticket.did===policy.did&&ticket.head===policy.head&&policy.previous===ticket.policy&&
        hash(policy.signer)===ticket.issuer&&!parent.devices.some(d=>d.key===packet.key)&&
        hash(policy.devices)===hash([...parent.devices,admin(packet.key)])&&
        policy.visibility===parent.visibility&&hash(policy.services)===hash(parent.services),
        'The grant does not match this device or the approved wallet policy.')
      check(files.some(Boolean)&&verify(policy.signer,grantProof(ticket,packet,encapsulation,authority,files),signature),
        'Invalid authorizing device signature.')
      checkKnownHead(authority)
      if(publication)checkDiscovery(publication,policy,ticket.descriptor)
      return {authority,files:files.slice()}
    }finally{raw.fill(0)}
  }finally{shared.fill(0)}
}

function checkDiscovery(result:directory.Resolution,policy:Policy,expected:string|null){
  // Only explicitly published service entries are public. A wallet can
  // keep additional providers private inside the encrypted authority.
  check(result.expires>Date.now()&&result.did===policy.did&&result.head===policy.head&&
    result.digest===expected&&result.services.length>0&&result.services.every(publicEntry=>
      policy.services.some(s=>s.origin===publicEntry.origin&&s.pin===publicEntry.pin)),
    'The public service record differs from the signed wallet policy. Check your providers before pairing.')
}
function pinned(did:string){
  return typeof localStorage==='undefined'?undefined:directory.stored(did)
}
function checkKnownHead(authority:Authority){
  // A private invitation may omit a public service lookup. It can never
  // roll back a previously verified controller history on this client.
  const prior=pinned(authority.bundle.did)
  if(prior)verifyHistory(authority.bundle,prior.descriptor.body.head)
}
async function discover(gateway:string,did:string,signal:AbortSignal){
  return directory.resolve(gateway,did,pinned(did),signal)
}

async function poll(ticket:Invitation,signal:AbortSignal,packet?:Request){
  const address=slot(ticket,packet)
  for(;;){
    fresh(ticket.expires,signal)
    const value=await relay.get(ticket.relay,address,signal)
    fresh(ticket.expires,signal)
    if(value!==null){
      check(value.length<=Math.ceil((packet?grantLimit:requestLimit)*4/3))
      return decode(value)
    }
    await new Promise<void>((resolve,reject)=>{
      const abort=()=>{clearTimeout(timer);reject(signal.reason)}
      const timer=setTimeout(()=>{signal.removeEventListener('abort',abort);resolve()},1000)
      signal.addEventListener('abort',abort,{once:true})
      if(signal.aborted)abort()
    })
  }
}

// Coalesce double clicks and retain successful stages. On an ambiguous network
// failure each retry sends the original ciphertext to the original slot.
function step<T>(run:()=>Promise<T>){
  let task:Promise<T>|undefined
  return ()=>task??=run().catch(error=>{task=undefined;throw error})
}

export type Source=Awaited<ReturnType<typeof begin>>
export async function begin(wallet:Wallet,origin:string,signal:AbortSignal,gateway?:string){
  signal.throwIfAborted()
  check(validOrigin(origin)&&(!gateway||validOrigin(gateway)),'Choose an exact HTTPS or localhost origin.')
  const {digest,policy}=verifyAuthority(wallet.authority)
  checkKnownHead(wallet.authority)
  const signer=deviceKey(wallet.seed)
  check(wallet.did===policy.did&&policy.devices.some(d=>d.key===signer&&d.rights.includes('admin')),
    'Only an enrolled administrator can link a device.')
  check(policy.devices.length<16&&policy.seq<63,'Remove a device or rotate the controller before adding another device.')
  const publicRecord=gateway?await discover(gateway,wallet.did,signal):undefined
  if(publicRecord)checkDiscovery(publicRecord,policy,publicRecord.digest)
  signal.throwIfAborted()
  const nonce=random(32)
  const invitation=JSON.stringify({profile:'zweb.pair/1',did:policy.did,head:policy.head,policy:digest,
    issuer:hash(signer),relay:origin,gateway:gateway||null,descriptor:publicRecord?.digest??null,
    expires:Date.now()+life,secret:encode(nonce)})
  nonce.fill(0)
  const ticket=parseInvitation(invitation)
  const stop=new AbortController()
  const active=AbortSignal.any([signal,stop.signal])
  const current=(expected:string)=>{
    fresh(ticket.expires,active)
    check(deviceKey(wallet.seed)===signer&&verifyAuthority(wallet.authority).digest===expected,
      'Wallet policy changed. Start pairing again.')
    if(publicRecord)checkDiscovery(publicRecord,policy,ticket.descriptor)
  }
  const review=step(async()=>{
    current(digest)
    const packet=await readRequest(ticket,await poll(ticket,active))
    current(digest)
    check(!policy.devices.some(d=>d.key===packet.key),'This signing key already has a grant.')
    const digits=comparison(ticket,packet)
    let pending:{wire:string,authority:Authority,digest:string}|undefined
    let committed=false
    const authorize=step(async()=>{
      if(!pending){
        current(digest)
        await wallet.confirm('Authorize a new administrator to manage devices and open private files')
        current(digest)
        checkKnownHead(wallet.authority)
        if(publicRecord&&typeof localStorage!=='undefined')directory.remember(publicRecord.publication)
        const authority=advance(wallet.authority,wallet.seed,{devices:[...policy.devices,admin(packet.key)]})
        const wire=await sealGrant(wallet,ticket,packet,authority)
        pending={wire,authority,digest:hash(authority.events.at(-1))}
      }
      if(!committed){
        current(digest)
        await wallet.update(pending.authority)
        committed=true
      }
      current(pending.digest)
      await relay.put(origin,slot(ticket,packet),pending.wire,ticket.expires,active)
    })
    async function approve(entered:string){
      fresh(ticket.expires,active)
      check(entered===digits,'The comparison number does not match the new device.')
      return authorize()
    }
    return {comparison:digits,key:packet.key,recipient:packet.recipient,approve}
  })
  return {invitation,expires:ticket.expires,review,cancel:()=>stop.abort()}
}

export type Target=Awaited<ReturnType<typeof receive>>
export async function receive(invitation:string,signal:AbortSignal){
  const ticket=parseInvitation(invitation)
  signal.throwIfAborted()
  const publication=ticket.gateway?await discover(ticket.gateway,ticket.did,signal):undefined
  if(publication)check(publication.digest===ticket.descriptor&&publication.head===ticket.head,
    'The public DID record changed. Check the publishing device and try again.')
  fresh(ticket.expires,signal)
  const signer=random(32),kemSeed=random(64)
  let grant:Awaited<ReturnType<typeof openGrant>>|undefined
  let closed=false
  const active=()=>!closed&&!signal.aborted&&Date.now()<ticket.expires&&(!publication||Date.now()<publication.expires)
  function wipe(){
    closed=true
    clearTimeout(timeout)
    signal.removeEventListener('abort',wipe)
    signer.fill(0)
    kemSeed.fill(0)
    grant?.files.fill(0)
  }
  const timeout=setTimeout(wipe,ticket.expires-Date.now())
  signal.addEventListener('abort',wipe,{once:true})
  try{
    const key=deviceKey(signer),recipient=encode(kem.pub(kemSeed))
    const packet={key,recipient,signature:sign(signer,requestProof(ticket,key,recipient))}
    const message=encode(await crypt('seal',ticket,bytes(packet)))
    fresh(ticket.expires,signal)
    const enroll=step(async()=>{
      fresh(ticket.expires,signal)
      await relay.put(ticket.relay,slot(ticket),message,ticket.expires,signal)
      fresh(ticket.expires,signal)
      const wait=step(async()=>{
        const wire=await poll(ticket,signal,packet)
        grant=await openGrant(ticket,packet,kemSeed,wire,publication)
        try{
          fresh(ticket.expires,signal)
          if(publication&&typeof localStorage!=='undefined')directory.remember(publication.publication)
          kemSeed.fill(0)
        }catch(error){wipe();throw error}
      })
      let installing:Promise<Wallet>|undefined
      async function activate(name:string){
        fresh(ticket.expires,signal)
        check(active(),'This device link is closed. Start pairing again.')
        check(grant,'Wait for approval on the enrolled device.')
        const {installWallet}=await import('./local-vault')
        fresh(ticket.expires,signal)
        const wallet=await installWallet(name,grant.authority,signer,grant.files,undefined,active)
        if(!active()){
          wallet.lock()
          wipe()
          throw Error('The link closed during enrollment. Check the local wallet before pairing again.')
        }
        wipe()
        return wallet
      }
      function install(name:string){
        return installing??=activate(name).finally(()=>{installing=undefined})
      }
      return {comparison:comparison(ticket,packet),wait,install}
    })
    return {did:ticket.did,expires:ticket.expires,enroll}
  }catch(error){wipe();throw error}
}
