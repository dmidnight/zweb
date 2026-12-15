import {expect,test} from 'bun:test'
import {createHash} from 'node:crypto'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import {pub,sign} from '../../../packages/pq/index.ts'
import {channel,code,comparison,handle,openBox,openMessage,recipient,sealBox,sealMessage,validateOffer,type Offer,type Packet} from './link-crypto.ts'

const origin='https://wallet.example:8443'
const random=(size:number)=>crypto.getRandomValues(new Uint8Array(size))
const encode=(data:Uint8Array)=>Buffer.from(data).toString('base64url')
const b64=(value:unknown)=>encode(bytes(value))
function flip(value:string,index=0){
  const raw=Buffer.from(value,'base64url')
  raw[index<0?raw.length+index:index]^=1
  return raw.toString('base64url')
}
function options():Offer {
  const rp={id:new URL(origin).hostname,name:'Zweb'}
  const user={id:code(),name:'Linked wallet',displayName:'Linked wallet'}
  return {
    requestId:code(),confirmation:code(),expires:Date.now()+300000,
    options:{rp,user,pubKeyCredParams:[-7,-257,-8].map(alg=>({type:'public-key',alg})),
      challenge:code(),timeout:120000,attestation:'none',
      authenticatorSelection:{userVerification:'required',residentKey:'required',requireResidentKey:true}}
  }
}

// These fixtures cover the browser's encrypted transcript and ML-DSA checks.
// Real WebAuthn signatures and CBOR are verified at the Rust HTTP boundary.
function setup() {
  const offer=options(),value=code(),seed=random(64),id=code()
  const delivery=recipient(seed)
  const signer=random(32),devicePublicKey=encode(pub(signer))
  const response:Packet['response']={
    id,rawId:id,type:'public-key',clientExtensionResults:{},
    response:{clientDataJSON:b64({type:'webauthn.create',origin,challenge:offer.options.challenge}),attestationObject:code()}
  }
  const auth=new Uint8Array(37)
  auth.set(createHash('sha256').update(new URL(origin).hostname).digest())
  auth[32]=5
  const assertion:Packet['assertion']={
    id,rawId:id,type:'public-key',clientExtensionResults:{},
    response:{
      clientDataJSON:b64({type:'webauthn.get',origin,challenge:offer.confirmation,crossOrigin:false}),
      signature:code(),authenticatorData:encode(auth),userHandle:handle(offer.options.user.id,devicePublicKey)
    }
  }
  const proof=bytes(['zweb.device/1',origin,'link',offer.requestId,offer.options.challenge,response,devicePublicKey,delivery])
  const packet:Packet={response,assertion,devicePublicKey,deviceSignature:encode(sign(signer,proof)),recipient:delivery}
  signer.fill(0)
  return {offer,value,seed,packet}
}

test('channel and passkey alias use separate canonical domains and strict inputs',()=>{
  const {value,offer,packet}=setup()
  expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/)
  expect(channel(value,origin)).toEqual(hash(['zweb.link.channel/1',origin,value]))
  expect(channel(value,origin)).not.toEqual(channel(value,'https://wallet.example'))
  expect(channel(value,origin)).not.toEqual(channel(code(),origin))
  const account=offer.options.user.id
  const expected=createHash('sha256').update(JSON.stringify(['zweb.link.handle/1',account,packet.devicePublicKey])).digest('base64url')
  expect(handle(account,packet.devicePublicKey)).toBe(expected)
  expect(handle(code(),packet.devicePublicKey)).not.toBe(expected)
  for(const invalid of ['A'.repeat(43),'A'.repeat(42)+'B',value+'=',value.slice(1),value+' ',value+'\n','🔑'.repeat(22)])
    expect(()=>channel(invalid,origin)).toThrow()
  expect(()=>recipient(new Uint8Array(64))).toThrow()
  expect(()=>recipient(random(63))).toThrow()
})

test('a stale offer, different origin, missing verification or extra ceremony inputs never reach enrollment',()=>{
  const o=options()
  expect(validateOffer(o,origin)).toBe(o)
  for(const bad of [null,[],{...o,expires:Date.now()-1},{...o,expires:Date.now()+600000},{...o,requestId:o.confirmation},
    {...o,confirmation:o.options.challenge},{...o,extra:true},{...o,options:{...o.options,user:{...o.options.user,id:'x'}}},
    ...[{extensions:{prf:{}}},{excludeCredentials:[]},{authenticatorSelection:{...o.options.authenticatorSelection,userVerification:'preferred'}},
      {authenticatorSelection:{...o.options.authenticatorSelection,residentKey:'preferred'}},{rp:{...o.options.rp,id:'example'}},
      {attestation:'direct'},{pubKeyCredParams:[{type:'public-key',alg:-7}]}].map(fields=>({...o,options:{...o.options,...fields}}))
  ])expect(()=>validateOffer(bad,origin)).toThrow()
  expect(()=>validateOffer(o,'http://wallet.example')).toThrow()
  expect(()=>validateOffer(o,'https://other.example')).toThrow()
})

test('the source authenticates the complete encrypted target packet and both compare the same digits',async()=>{
  const {value,offer,packet}=setup()
  const message=await sealMessage(value,offer,packet,origin)
  expect(message.length).toBeLessThan(65536)
  expect(message).not.toContain(value)
  expect(message).not.toContain(packet.recipient)
  expect(await sealMessage(value,offer,packet,origin)).not.toBe(message)
  const review=await openMessage(value,offer,message,origin)
  expect(review).toEqual(packet)
  const digits=comparison(value,offer,packet,origin)
  expect(digits).toMatch(/^\d{8}$/)
  expect(comparison(value,offer,review,origin)).toBe(digits)
  for(const invalid of [flip(message),flip(message,12),flip(message,-1),message+'=',message.slice(1),'A'.repeat(65537)])
    await expect(openMessage(value,offer,invalid,origin)).rejects.toThrow()
  await expect(openMessage(code(),offer,message,origin)).rejects.toThrow()
  await expect(openMessage(value,{...offer,expires:offer.expires-1},message,origin)).rejects.toThrow()
  await expect(openMessage(value,offer,message,'https://wallet.example:8444')).rejects.toThrow()
})

test('changed registration, recipient, account, verification flags or assertion challenge cannot be approved',async()=>{
  const {value,offer,packet}=setup()
  const {response,assertion}=packet
  const altered=(fields:Partial<Packet['assertion']['response']>)=>({...packet,
    assertion:{...assertion,response:{...assertion.response,...fields}}})
  for(const invalid of [
    {...packet,recipient:recipient(random(64))},{...packet,recipient:encode(new Uint8Array(1184))},
    {...packet,devicePublicKey:flip(packet.devicePublicKey)},{...packet,deviceSignature:flip(packet.deviceSignature)},
    {...packet,response:{...response,rawId:code()}},{...packet,response:{...response,authenticatorAttachment:'platform' as const}},
    {...packet,assertion:{...assertion,id:code()}},{...packet,extra:true},altered({userHandle:code()}),
    altered({authenticatorData:flip(assertion.response.authenticatorData)}),
    altered({authenticatorData:flip(assertion.response.authenticatorData,32)}),
    altered({clientDataJSON:b64({type:'webauthn.get',origin,challenge:offer.options.challenge})}),
    altered({clientDataJSON:b64({type:'webauthn.get',origin,challenge:offer.confirmation,crossOrigin:true})})
  ])await expect(sealMessage(value,offer,invalid,origin)).rejects.toThrow()
  const noHandle=altered({userHandle:undefined})
  const message=await sealMessage(value,offer,noHandle,origin)
  expect((await openMessage(value,offer,message,origin)).assertion.response.userHandle).toBeUndefined()
})

test('only this recipient can open the storage key and DWN pin under this exact offer and response',async()=>{
  const {value,offer,packet,seed}=setup()
  const storage=random(32),pin=hash('provider')
  const box=await sealBox(value,offer,packet,storage,pin,origin)
  expect(box.length).toBeLessThan(4096)
  expect(box).not.toContain(pin)
  expect(box).not.toContain(value)
  expect(box).not.toContain(encode(storage))
  expect(await sealBox(value,offer,packet,storage,pin,origin)).not.toBe(box)
  const restored=await openBox(value,offer,packet,box,seed,origin)
  expect(restored.pin).toBe(pin)
  expect(restored.storage).toEqual(storage)
  restored.storage.fill(0)
  expect(storage.some(Boolean)).toBe(true)
  const withoutPin=await sealBox(value,offer,packet,storage,null,origin)
  expect(withoutPin.length).toBe(box.length)
  expect(await openBox(value,offer,packet,withoutPin,seed,origin)).toEqual({storage,pin:null})
  for(const bad of [flip(box),flip(box,1088),flip(box,1100),flip(box,-1),box.slice(1),box+'='])
    await expect(openBox(value,offer,packet,bad,seed,origin)).rejects.toThrow()
  await expect(openBox(code(),offer,packet,box,seed,origin)).rejects.toThrow()
  await expect(openBox(value,offer,packet,box,random(64),origin)).rejects.toThrow()
  await expect(openBox(value,{...offer,expires:offer.expires-5},packet,box,seed,origin)).rejects.toThrow()
  const changed=structuredClone(packet)
  changed.assertion.response.signature=code()
  await expect(openBox(value,offer,changed,box,seed,origin)).rejects.toThrow()
  for(const invalid of ['','sha256:','sha256:'+'F'.repeat(64),pin+' ',pin.slice(1)])
    await expect(sealBox(value,offer,packet,storage,invalid,origin)).rejects.toThrow()
  await expect(sealBox(value,offer,packet,new Uint8Array(32),pin,origin)).rejects.toThrow()
  storage.fill(0)
  seed.fill(0)
})
