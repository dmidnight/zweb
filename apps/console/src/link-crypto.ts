// Only the signed-in browser and the receiving device see the setup code.
// The service relays opaque messages until the owner confirms the transcript.
// The receiving device keeps the ephemeral ML-KEM seed until it opens the box.
import type {AuthenticationResponseJSON,PublicKeyCredentialCreationOptionsJSON,RegistrationResponseJSON} from '@simplewebauthn/browser'
import {hmac} from '@noble/hashes/hmac'
import {sha256} from '@noble/hashes/sha256'
import {sha384} from '@noble/hashes/sha512'
import {bytesToHex,hexToBytes} from '@noble/hashes/utils'
import {bytes} from '../../../packages/kernel/index.ts'
import * as kem from '../../../packages/kem/index.ts'
import {verify} from '../../../packages/pq/index.ts'

export type Offer={
  requestId:string
  options:PublicKeyCredentialCreationOptionsJSON
  confirmation:string
  expires:number
}
export type Packet={
  response:RegistrationResponseJSON
  devicePublicKey:string
  deviceSignature:string
  assertion:AuthenticationResponseJSON
  recipient:string
}
type Raw=Uint8Array<ArrayBuffer>
const ivSize=12,tagSize=16,kemSize=1088,maxMessage=65536
const utf8=new TextDecoder('utf-8',{fatal:true})

function check(ok:unknown):asserts ok {
  if(!ok)throw Error('Invalid device link. Start again from your enrolled wallet.')
}
function encode(raw:Uint8Array) {
  return btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(value:unknown,size?:number) {
  check(typeof value==='string' && value.length<=maxMessage && value.length%4!==1 &&
    (size===undefined||value.length===Math.ceil(size*4/3)) && /^[A-Za-z0-9_-]+$/.test(value))
  const raw=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  if(encode(raw)!==value) {
    raw.fill(0)
    throw Error('Invalid device link encoding.')
  }
  return raw
}
function secret(value:string) {
  const raw=decode(value,32)
  check(raw.some(Boolean))
  return raw
}
export function code() {
  const random=crypto.getRandomValues(new Uint8Array(32))
  try{return encode(random)}finally{random.fill(0)}
}
export function channel(value:string,origin=location.origin) {
  secret(value).fill(0)
  const input=bytes(['zweb.link.channel/1',origin,value])
  try{return 'sha256:'+bytesToHex(sha256(input))}finally{input.fill(0)}
}
export function handle(account:string,devicePublicKey:string) {
  decode(account,32)
  decode(devicePublicKey,1952)
  return encode(sha256(bytes(['zweb.link.handle/1',account,devicePublicKey])))
}
export function recipient(seed:Uint8Array) {
  check(seed.length===64 && seed.some(Boolean))
  return encode(kem.pub(seed))
}

function exact(value:unknown,fields:string[]):boolean {
  return !!value && typeof value==='object' && !Array.isArray(value) &&
    Object.keys(value).length===fields.length && fields.every(key=>Object.hasOwn(value,key))
}
export function validateOffer(value:unknown,origin=location.origin):Offer {
  const url=new URL(origin)
  check(url.origin===origin && (url.protocol==='https:' || url.protocol==='http:' && url.hostname==='localhost'))
  check(exact(value,['requestId','options','confirmation','expires']))
  const offer=value as Offer
  const {requestId,confirmation,expires,options}=offer
  check(Number.isSafeInteger(expires) && expires>Date.now() && expires<=Date.now()+330000)
  check(exact(options,['rp','user','pubKeyCredParams','challenge','timeout','attestation','authenticatorSelection']))
  const {rp,user,pubKeyCredParams,challenge,authenticatorSelection:selection}=options
  check(exact(rp,['id','name']) && rp.id===url.hostname && rp.name==='Zweb')
  check(exact(user,['id','name','displayName']) && typeof user.name==='string' && typeof user.displayName==='string')
  for(const item of [user.id,requestId,confirmation,challenge])decode(item,32)
  check(new Set([requestId,confirmation,challenge]).size===3)
  check(exact(selection,['residentKey','requireResidentKey','userVerification']) &&
    selection?.residentKey==='required' && selection.requireResidentKey===true && selection.userVerification==='required')
  check(options.attestation==='none' && options.timeout===120000 &&
    Array.isArray(pubKeyCredParams) && pubKeyCredParams.length===3 &&
    pubKeyCredParams.every((param,i)=>exact(param,['type','alg'])&&param.type==='public-key'&&param.alg===[-7,-257,-8][i]))
  return offer
}

function clientData(encoded:string,type:string,challenge:string,origin:string) {
  const data=JSON.parse(utf8.decode(decode(encoded)))
  check(data?.type===type && data.challenge===challenge && data.origin===origin &&
    (data.crossOrigin===undefined||data.crossOrigin===false) && data.topOrigin===undefined)
}

// The service separately checks attestation, credential ownership, counters,
// and the signed confirmation assertion before releasing any storage box.
function validatePacket(offer:Offer,p:Packet,origin:string) {
  check(exact(p,['response','devicePublicKey','deviceSignature','assertion','recipient']))
  const {response,assertion,devicePublicKey,deviceSignature}=p
  check(kem.valid(decode(p.recipient,1184)))
  check(response?.id && response.id===assertion?.id && decode(response.id).length<=1023)
  for(const item of [response,assertion]) {
    check(item.type==='public-key' && item.id===item.rawId && exact(item.clientExtensionResults,[]))
  }
  const {requestId,options,confirmation}=offer
  clientData(response.response.clientDataJSON,'webauthn.create',options.challenge,origin)
  clientData(assertion.response.clientDataJSON,'webauthn.get',confirmation,origin)
  decode(response.response.attestationObject)
  decode(assertion.response.signature)
  const {userHandle,authenticatorData}=assertion.response
  check(userHandle==null||userHandle===''||userHandle===handle(options.user.id,devicePublicKey))
  const auth=decode(authenticatorData)
  const rp=sha256(new URL(origin).hostname)
  check(auth.length>=37 && rp.every((b,i)=>auth[i]===b) && (auth[32]&69)===5)
  const proof=bytes(['zweb.device/1',origin,'link',requestId,options.challenge,response,devicePublicKey,p.recipient])
  check(verify(decode(devicePublicKey,1952),proof,decode(deviceSignature,3309)))
}

function context(profile:string,value:string,offer:Offer,origin:string,packet?:Packet) {
  validateOffer(offer,origin)
  if(packet!==undefined)validatePacket(offer,packet,origin)
  return [profile,origin,channel(value,origin),offer,...(packet===undefined?[]:[packet])]
}
export function comparison(value:string,offer:Offer,packet:Packet,origin=location.origin) {
  const data=bytes(context('zweb.link.comparison/1',value,offer,origin,packet))
  const key=secret(value)
  try{
    const mac=hmac(sha384,key,data)
    let digits=0
    for(let i=0;i<6;i++)digits=digits*256+mac[i]
    mac.fill(0)
    return String(digits%100000000).padStart(8,'0')
  }finally{key.fill(0)}
}

async function derive(material:Raw,salt:Raw,aad:Raw) {
  // The canonical transcript can exceed WebCrypto's HKDF info allowance.
  const info=await crypto.subtle.digest('SHA-384',aad)
  const key=await crypto.subtle.importKey('raw',material,'HKDF',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt,info},key,
    {name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
function concat(...parts:Raw[]) {
  const data=new Uint8Array(parts.reduce((n,p)=>n+p.length,0))
  let at=0
  for(const part of parts){data.set(part,at);at+=part.length}
  return data
}
async function open(key:CryptoKey,iv:Raw,additionalData:Raw,data:Raw) {
  try{
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData},key,data))
  }catch{throw Error('Could not authenticate this device link. Start again from your enrolled wallet.')}
}

// Message wire format: nonce || encrypted canonical packet || authentication tag.
export async function sealMessage(value:string,offer:Offer,packet:Packet,origin=location.origin) {
  const additionalData=bytes(context('zweb.link.message/1',value,offer,origin))
  validatePacket(offer,packet,origin)
  const data=bytes(packet)
  check(data.length+ivSize+tagSize<=maxMessage*3/4)
  const iv=crypto.getRandomValues(new Uint8Array(ivSize))
  const raw=secret(value)
  try{
    const key=await derive(raw,iv,additionalData)
    const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,data)
    return encode(concat(iv,new Uint8Array(sealed)))
  }finally{raw.fill(0);data.fill(0)}
}
export async function openMessage(value:string,offer:Offer,message:string,origin=location.origin):Promise<Packet> {
  const aad=bytes(context('zweb.link.message/1',value,offer,origin))
  const wire=decode(message)
  check(wire.length>ivSize+tagSize)
  const iv=wire.subarray(0,ivSize)
  const raw=secret(value)
  try{
    const key=await derive(raw,iv,aad)
    const data=await open(key,iv,aad,wire.subarray(ivSize))
    try{
      const packet:Packet=JSON.parse(utf8.decode(data))
      validatePacket(offer,packet,origin)
      const canonical=bytes(packet)
      check(canonical.length===data.length && data.every((b,i)=>b===canonical[i]))
      return packet
    }finally{data.fill(0)}
  }finally{raw.fill(0)}
}

// A fixed-size encrypted payload includes the wallet key and its trust pin.
// A setup code alone cannot open a recorded box. No pin is exposed in cleartext.
const payloadSize=32+1+32
export async function sealBox(value:string,offer:Offer,packet:Packet,storage:Raw,pin:string|null,origin=location.origin) {
  check(storage.length===32 && storage.some(Boolean))
  check(pin===null||typeof pin==='string' && /^sha256:[a-f0-9]{64}$/.test(pin))
  const base=context('zweb.link.box/1',value,offer,origin,packet)
  const {ciphertext,shared}=kem.encapsulate(decode(packet.recipient,1184))
  const salt=secret(value)
  const payload=new Uint8Array(payloadSize)
  try{
    payload.set(storage)
    if(pin!==null){
      payload[32]=1
      payload.set(hexToBytes(pin.slice(7)),33)
    }
    const additionalData=bytes([...base,encode(ciphertext)])
    const key=await derive(shared,salt,additionalData)
    const iv=crypto.getRandomValues(new Uint8Array(ivSize))
    const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,payload)
    return encode(concat(ciphertext,iv,new Uint8Array(sealed)))
  }finally{shared.fill(0);salt.fill(0);payload.fill(0)}
}
export async function openBox(value:string,offer:Offer,packet:Packet,box:string,seed:Uint8Array,origin=location.origin) {
  const base=context('zweb.link.box/1',value,offer,origin,packet)
  check(recipient(seed)===packet.recipient)
  const wire=decode(box,kemSize+ivSize+payloadSize+tagSize)
  const ciphertext=wire.subarray(0,kemSize)
  const iv=wire.subarray(kemSize,kemSize+ivSize)
  const aad=bytes([...base,encode(ciphertext)])
  const shared=kem.decapsulate(seed,ciphertext)
  const salt=secret(value)
  try{
    const key=await derive(shared,salt,aad)
    const payload=await open(key,iv,aad,wire.subarray(kemSize+ivSize))
    try{
      check(payload.subarray(0,32).some(Boolean))
      const digest=payload.subarray(33)
      check(payload[32]===1 || payload[32]===0 && !digest.some(Boolean))
      return {storage:payload.slice(0,32),pin:payload[32]===1?'sha256:'+bytesToHex(digest):null}
    }finally{payload.fill(0)}
  }finally{shared.fill(0);salt.fill(0)}
}
