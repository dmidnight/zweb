import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {createCipheriv,createDecipheriv,createHash,createHmac,hkdfSync,randomBytes} from 'node:crypto'
import {create,rotate} from '../../../packages/identity/index.ts'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import * as kem from '../../../packages/kem/index.ts'
import {admin,advance,decode,deviceKey,encode,genesis,sign,verifyAuthority,type Authority} from '../../../packages/wallet/authority.ts'
import {publication,type Publication} from '../../../packages/wallet/directory.ts'
import {begin,parseInvitation,receive} from './local-pair'
import type {Wallet} from './local-vault'

const relay='https://mailbox.example'
const gateway='https://resolver.example'
const providers=[
  {origin:'https://private.example',pin:hash(['private provider'])},
  {origin:'https://available.example',pin:hash(['discoverable provider'])}
]
const fresh=()=>crypto.getRandomValues(new Uint8Array(32))
function fixture(){
  const seed=fresh(),controller=fresh(),successor=fresh()
  const bundle=create(controller,successor)
  const original=genesis(bundle,controller,[admin(deviceKey(seed))],providers)
  let authority=original
  const count={confirmation:0,update:0}
  const wallet:Wallet={
    name:'Private wallet label',did:bundle.did,seed,files:fresh(),controller,successor,locked:false,
    get authority(){return authority},
    async confirm(){count.confirmation++},
    async update(next:Authority){verifyAuthority(next,authority);count.update++;authority=next},
    async rotate(){assert.fail()},lock(){assert.fail()}
  }
  return {wallet,controller,original,count}
}

type Packet={slot:string,ciphertext:string,expires:number}
function channel(){
  const calls:string[]=[],queries:string[]=[],writes:Packet[]=[]
  const slots=new Map<string,string>()
  const stop=new AbortController()
  const state={
    ...fixture(),signal:stop.signal,slots,queries,calls,writes,publication:undefined as Publication|undefined,
    rejectNext:false,override:undefined as string|undefined
  }
  const previous=globalThis.fetch
  globalThis.fetch=Object.assign(async(url:unknown,options:RequestInit={})=>{
    assert.equal(options.credentials,'omit')
    assert.equal(options.redirect,'error')
    assert.equal(options.method,'POST')
    const text=String(options.body)
    if(url===gateway+'/api/edge/directory/resolve'){
      queries.push(text)
      return Response.json({publication:state.publication})
    }
    calls.push(text)
    const packet:Packet=JSON.parse(text)
    assert.match(packet.slot,/^sha256:[0-9a-f]{64}$/)
    if(url===relay+'/api/edge/relay/get'){
      assert.deepEqual(Object.keys(packet),['slot'])
      return Response.json({ciphertext:state.override??slots.get(packet.slot)??null})
    }
    assert.equal(url,relay+'/api/edge/relay/put')
    assert.deepEqual(Object.keys(packet).sort(),['ciphertext','expires','slot'])
    writes.push(packet)
    const prior=slots.get(packet.slot)
    if(prior&&prior!==packet.ciphertext)return new Response(null,{status:409})
    slots.set(packet.slot,packet.ciphertext)
    if(state.rejectNext){
      state.rejectNext=false
      return new Response(null,{status:400})
    }
    return Response.json({ok:true})
  },previous)
  return {state,[Symbol.dispose](){stop.abort();globalThis.fetch=previous}}
}

test('pairing previews are local, bounded, canonical and unexpired',async()=>{
  using io=channel()
  const {wallet,signal,calls}=io.state
  const {invitation,expires}=await begin(wallet,relay,signal)
  const ticket=parseInvitation(invitation)
  assert.equal(ticket.did,wallet.did)
  assert.equal(ticket.expires,expires)
  assert.equal(ticket.gateway,null)
  assert.equal(ticket.descriptor,null)
  assert.equal(decode(ticket.secret).length,32)
  for(const change of [
    {profile:'other'},{did:'did:web:fake'},{head:'bad'},{policy:'wrong'},{issuer:123},
    {relay:relay+'/wallet'},{relay:'http://mailbox.example'},{gateway},{descriptor:hash([])},
    {secret:encode(new Uint8Array(32))},{secret:ticket.secret+'='},{expires:Date.now()},
    {expires:Date.now()+360_000},{extra:1}
  ])assert.throws(()=>parseInvitation(JSON.stringify({...ticket,...change})))
  assert.throws(()=>parseInvitation(invitation+' '))
  assert.throws(()=>parseInvitation(invitation.replace('{','{"profile":"bad",')))
  assert.throws(()=>parseInvitation(' '.repeat(801)))
  assert.equal(calls.length,0)
})

test('private pairing grants only one fresh administrator after comparison and one user verification',async()=>{
  using io=channel()
  const {wallet,signal,calls,writes,queries,count,original,controller}=io.state
  const source=await begin(wallet,relay,signal)
  const ticket=parseInvitation(source.invitation)
  const target=await receive(source.invitation,signal)
  const enrollment=await target.enroll()
  await assert.rejects(enrollment.install('Unapproved'),/Wait for approval/)
  const review=await source.review()
  assert.match(review.comparison,/^[0-9]{8}$/)
  assert.equal(review.comparison,enrollment.comparison)
  assert.notEqual(review.key,deviceKey(wallet.seed))
  await assert.rejects(review.approve('incorrect'),/comparison/)
  assert.deepEqual(count,{confirmation:0,update:0})
  assert.equal(writes.length,1)
  await Promise.all([review.approve(enrollment.comparison),review.approve(enrollment.comparison)])
  await enrollment.wait()
  assert.deepEqual(count,{confirmation:1,update:1})
  assert.equal(writes.length,2)
  assert.notEqual(writes[0].slot,writes[1].slot)
  const {policy}=verifyAuthority(wallet.authority,original)
  assert.equal(policy.previous,ticket.policy)
  assert.deepEqual(policy.devices,[admin(deviceKey(wallet.seed)),admin(review.key)])
  assert.deepEqual(policy.services,providers)
  assert.equal(queries.length,0)
  for(const value of [wallet.did,wallet.name,encode(controller),encode(wallet.successor!),encode(wallet.files),
    encode(wallet.seed),review.recipient,review.key,providers[0].origin,providers[0].pin]){
    assert(!calls.join('').includes(value))
    if(value!==wallet.did)assert(!source.invitation.includes(value))
  }
  for(const value of [ticket.secret,ticket.head,ticket.policy,ticket.issuer])assert(!calls.join('').includes(value))
  await assert.rejects((await receive(source.invitation,signal)).enroll(),/used/)
})

test('ambiguous delivery retries are byte-identical with no extra authorization',async()=>{
  using io=channel()
  const {wallet,signal,writes,count}=io.state
  const source=await begin(wallet,relay,signal)
  const target=await receive(source.invitation,signal)
  io.state.rejectNext=true
  await assert.rejects(target.enroll(),/relay/)
  const enrollment=await target.enroll()
  assert.deepEqual(writes[0],writes[1])
  const review=await source.review()
  io.state.rejectNext=true
  await assert.rejects(review.approve(enrollment.comparison),/relay/)
  await review.approve(enrollment.comparison)
  assert.deepEqual(writes[2],writes[3])
  assert.deepEqual(count,{confirmation:1,update:1})
  await enrollment.wait()
})

function flip(value:string,index:number){
  const raw=decode(value)
  raw[index]^=1
  return encode(raw)
}
test('the relay cannot swap requests, grants, encapsulations, invitations or recipients',async()=>{
  using io=channel()
  const {wallet,signal,writes,count,slots}=io.state
  const source=await begin(wallet,relay,signal)
  const first=await (await receive(source.invitation,signal)).enroll()
  io.state.override=flip(writes[0].ciphertext,0)
  await assert.rejects(source.review(),/authenticate/)
  io.state.override=writes[0].ciphertext
  const other=await begin(wallet,relay,signal)
  await assert.rejects(other.review(),/authenticate/)
  const review=await source.review()
  // Simulate a dishonest relay accepting a second request for the same QR.
  slots.clear()
  const second=await (await receive(source.invitation,signal)).enroll()
  await review.approve(first.comparison)
  assert.deepEqual(count,{confirmation:1,update:1})
  const grant=writes[2].ciphertext
  for(const position of [0,1088,1200]){
    io.state.override=flip(grant,position)
    await assert.rejects(first.wait(),/authenticate/)
  }
  io.state.override=grant
  await assert.rejects(second.wait(),/authenticate/)
  await first.wait()
})

test('an authenticated box still requires a signed recipient key and the exact approved extension',async()=>{
  // Independently exercise the wire format with Bun's crypto API. Here the
  // peer has the entire QR secret and can form valid AEAD boxes.
  using io=channel()
  const {wallet,signal,writes,original}=io.state
  const source=await begin(wallet,relay,signal)
  const ticket=parseInvitation(source.invitation)
  const target=await (await receive(source.invitation,signal)).enroll()
  const secret=decode(ticket.secret)
  const sha384=(raw:Uint8Array)=>createHash('sha384').update(raw).digest()
  const derive=(ikm:Uint8Array,salt:Uint8Array,aad:Uint8Array)=>
    Buffer.from(hkdfSync('sha384',ikm,salt,sha384(aad),32))
  function box(key:Buffer,nonce:Uint8Array,aad:Uint8Array,data:Uint8Array){
    const cipher=createCipheriv('aes-256-gcm',key,nonce)
    cipher.setAAD(aad)
    return Buffer.concat([nonce,cipher.update(data),cipher.final(),cipher.getAuthTag()])
  }
  const wire=decode(writes[0].ciphertext)
  const iv=wire.slice(0,12)
  const aad=bytes(['zweb.pair.message/1',hash(ticket)])
  const decipher=createDecipheriv('aes-256-gcm',derive(secret,iv,aad),iv)
  decipher.setAAD(aad)
  decipher.setAuthTag(wire.slice(-16))
  const plain=Buffer.concat([decipher.update(wire.slice(12,-16)),decipher.final()])
  const packet=JSON.parse(plain.toString('utf8'))
  const tag=createHmac('sha384',secret).update(bytes(['zweb.pair.compare/1',hash(ticket),hash(packet)])).digest()
  assert.equal(target.comparison,String(tag.readUIntBE(0,6)%100_000_000).padStart(8,'0'))
  assert.equal(writes[0].slot,hash(['zweb.pair.slot/1','request',ticket]))
  const next=randomBytes(12)
  const changed=bytes({...packet,recipient:encode(kem.pub(randomBytes(64)))})
  io.state.override=encode(box(derive(secret,next,aad),next,aad,changed))
  await assert.rejects(source.review(),/recipient proof/)

  const devices=[admin(deviceKey(wallet.seed)),admin(packet.key)]
  function issue(authority:Authority,files=wallet.files){
    const {ciphertext,shared}=kem.encapsulate(decode(packet.recipient))
    const proof=['zweb.pair.grant/1',hash(ticket),hash(packet),encode(ciphertext),hash(authority),encode(sha384(wallet.files))]
    const auth=bytes(['zweb.pair.box/1',hash(ticket),hash(packet),encode(ciphertext)])
    const payload=Buffer.concat([files,bytes({authority,signature:sign(wallet.seed,proof)})])
    const sealed=box(derive(shared,secret,auth),randomBytes(12),auth,payload)
    io.state.override=encode(Buffer.concat([ciphertext,sealed]))
  }
  issue(advance(original,wallet.seed,{devices,services:[]}))
  await assert.rejects(target.wait(),/signed|approved wallet policy/)
  const valid=advance(original,wallet.seed,{devices})
  issue(valid,fresh())
  await assert.rejects(target.wait(),/signature/)
  issue(valid)
  await target.wait()
  const last=JSON.parse(io.state.calls.at(-1)!)
  assert.equal(last.slot,hash(['zweb.pair.slot/1','grant',ticket,hash(packet)]))
})

test('cancellation and policy changes during user verification prevent a grant',async()=>{
  for(const cancel of [true,false]){
    using io=channel()
    const {wallet,signal,writes}=io.state
    const source=await begin(wallet,relay,signal)
    const recipient=await (await receive(source.invitation,signal)).enroll()
    const review=await source.review()
    wallet.confirm=async()=>{
      if(cancel)source.cancel()
      else await wallet.update(advance(wallet.authority,wallet.seed,{services:[]}))
    }
    await assert.rejects(review.approve(recipient.comparison),cancel?/abort/i:/policy changed/)
    assert.equal(writes.length,1)
    assert.equal(verifyAuthority(wallet.authority).policy.devices.length,1)
  }
})

test('the five-minute deadline also applies during approval and before installation',async()=>{
  using io=channel()
  const {wallet,signal,writes,count}=io.state
  const now=Date.now
  try{
    const source=await begin(wallet,relay,signal)
    const recipient=await (await receive(source.invitation,signal)).enroll()
    const review=await source.review()
    wallet.confirm=async()=>{Date.now=()=>source.expires}
    await assert.rejects(review.approve(recipient.comparison),/expired/)
    await assert.rejects(recipient.wait(),/expired/)
    await assert.rejects(recipient.install('Phone'),/expired/)
    assert.equal(count.update,0)
    assert.equal(writes.length,1)
  }finally{Date.now=now}
})

test('private pairing respects a local controller checkpoint without contacting a directory',async()=>{
  using io=channel()
  const {wallet,signal,queries}=io.state
  const source=await begin(wallet,relay,signal)
  const recipient=await (await receive(source.invitation,signal)).enroll()
  const review=await source.review()
  await review.approve(recipient.comparison)
  const rotated=rotate(wallet.authority.bundle,wallet.successor!,fresh())
  const known=publication(rotated,wallet.successor!,[providers[1]])
  const prior=Object.getOwnPropertyDescriptor(globalThis,'localStorage')
  Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>JSON.stringify(known)}})
  try{
    await assert.rejects(recipient.wait(),/trusted head/)
    await assert.rejects(begin(wallet,relay,signal),/trusted head/)
    assert.deepEqual(queries,[])
  }finally{
    if(prior)Object.defineProperty(globalThis,'localStorage',prior)
    else Reflect.deleteProperty(globalThis,'localStorage')
  }
})

test('both clients independently verify opted-in public services, rejecting stale or mismatched responses',async()=>{
  using io=channel()
  const {wallet,signal,controller,queries,original}=io.state
  const signed=publication(original.bundle,controller,[providers[1]])
  io.state.publication=signed
  const source=await begin(wallet,relay,signal,gateway)
  const ticket=parseInvitation(source.invitation)
  assert.equal(ticket.gateway,gateway)
  assert.equal(ticket.descriptor,hash(signed.descriptor))
  assert(!source.invitation.includes(providers[0].origin))
  assert(!source.invitation.includes(providers[1].origin))
  const target=await receive(source.invitation,signal)
  const enrollment=await target.enroll()
  const review=await source.review()
  await review.approve(enrollment.comparison)
  await enrollment.wait()
  assert.deepEqual(queries.map(text=>JSON.parse(text)),[{did:wallet.did},{did:wallet.did}])
  io.state.publication=publication(original.bundle,controller,[],signed)
  await assert.rejects(receive(source.invitation,signal),/public DID record changed/)
  await assert.rejects(begin(wallet,relay,signal,gateway),/differs from the signed wallet/)
  io.state.publication=publication(original.bundle,controller,[{...providers[1],pin:hash(['wrong pin'])}],signed)
  await assert.rejects(begin(wallet,relay,signal,gateway),/differs from the signed wallet/)
  io.state.publication.descriptor.body.services=providers
  await assert.rejects(receive(source.invitation,signal),/signature/)
})
