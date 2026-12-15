import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {openFile,openManifest,prepareFile} from '../../../packages/dwn/drive'
import {commitment,create,publicKey,verify as verifySolo} from '../../../packages/identity'
import {open,seal} from '../../../packages/identity/wallet-archive'
import {hash} from '../../../packages/kernel'
import {admin,advance,encode,genesis,sign,verifyAuthority,type Authority,type Device} from '../../../packages/wallet/authority'
import {openKit,prepareKit,rotateController} from './local-recovery'
import type {Bytes,Controls} from './local-seal'

const fresh=()=>crypto.getRandomValues(new Uint8Array(32))
const service={origin:'https://dwn.example',pin:hash('provider')}
const fileKey=(bytes:Bytes)=>crypto.subtle.importKey('raw',bytes,'AES-GCM',false,['encrypt','decrypt'])
function fixture(){
  const controller=fresh(),successor=fresh(),seed=fresh(),files=fresh()
  const owner=admin(publicKey(seed))
  const reader:Device={key:publicKey(fresh()),rights:['read']}
  const initial=genesis(create(controller,successor),controller,[owner],[service])
  const authority=advance(initial,seed,{devices:[owner,reader]})
  return {name:'Wallet',controller,successor,seed,files,authority}
}

function checkRotation(original:ReturnType<typeof fixture>,next:Authority,keys:Controls){
  const old=verifyAuthority(original.authority).policy
  const {policy}=verifyAuthority(next,original.authority)
  assert.equal(policy.did,old.did)
  assert.equal(policy.seq,0)
  assert.equal(policy.previous,null)
  assert.equal(policy.visibility,'private')
  assert.deepEqual(policy.services,[service])
  const history=verifySolo(next.bundle,old.head)
  assert.equal(history.version,3)
  assert.equal(history.keys[1],publicKey(original.successor))
  assert.equal(history.keys[2],publicKey(keys.controller))
  assert.equal(history.next,commitment(keys.successor))
  assert.equal(policy.signer,publicKey(keys.controller))
  assert.throws(()=>verifyAuthority(original.authority,next),/rollback/)
  return policy
}

test('controller rotation keeps the reviewed grants and disposes temporary key material',async()=>{
  const wallet=fixture()
  const {digest,policy}=verifyAuthority(wallet.authority)
  let material:Bytes[]=[]
  const rotate=async(authority:Authority,controller:Bytes,successor:Bytes)=>{
    material=[controller,successor]
    assert.deepEqual(checkRotation(wallet,authority,{controller,successor}).devices,policy.devices)
  }
  await assert.rejects(rotateController({...wallet,rotate},hash('stale grants')),/permissions changed/)
  assert.equal(material.length,0)
  await rotateController({...wallet,rotate},digest)
  assert.equal(material.length,2)
  assert(material.every(key=>!key.some(Boolean)))
  assert(wallet.controller.some(Boolean)&&wallet.successor.some(Boolean))
})

test('failed storage erases pending controller secrets without mutating the original wallet',async()=>{
  const wallet=fixture()
  const before=structuredClone(wallet)
  let material:Bytes[]=[]
  const rotate=async(_:Authority,controller:Bytes,successor:Bytes)=>{
    material=[controller,successor]
    throw Error('Local storage unavailable')
  }
  await assert.rejects(rotateController({...wallet,rotate},verifyAuthority(wallet.authority).digest),/storage unavailable/)
  assert.equal(material.length,2)
  assert(material.every(key=>!key.some(Boolean)))
  assert.deepEqual(wallet,before)
})

test('linked clients and mismatched keys cannot create kits or rotate',async()=>{
  const wallet=fixture()
  const {digest}=verifyAuthority(wallet.authority)
  for(const invalid of [
    {...wallet,controller:undefined,successor:undefined},
    {...wallet,controller:fresh()},{...wallet,successor:fresh()},
    {...wallet,seed:fresh()},{...wallet,files:wallet.seed}
  ]){
    await assert.rejects(prepareKit(invalid))
    let installed=false
    await assert.rejects(rotateController({...invalid,rotate:async()=>{installed=true}},digest))
    assert(!installed)
  }
})

test('restore uses a fresh administrator, preserves prior encrypted files, and consumes only one rotation across retries',async()=>{
  const wallet=fixture()
  const {did,head,devices}=verifyAuthority(wallet.authority).policy
  const [plan]=await prepareFile(await fileKey(wallet.files),did,new File(['private data'],'note.txt'))
  const record=await plan.read()
  const {archive,shares}=await prepareKit(wallet)
  const draft=await openKit(archive,[shares[2],shares[0]])
  assert.equal(draft.did,did)
  assert.equal(draft.name,wallet.name)
  assert.equal(draft.head,head)
  assert.deepEqual(draft.services,[service])
  draft.services.length=0 // Untrusted rendering state must never affect the actual pins.
  let pending:Authority|undefined
  await assert.rejects(draft.install(async(_,authority)=>{
    pending=structuredClone(authority)
    await assert.rejects(draft.install(async()=>{}),/no longer available/)
    throw Error('Passkey prompt cancelled')
  }),/cancelled/)
  let material:Bytes[]=[]
  const restored=await draft.install(async(name,authority,seed,files,controls)=>{
    assert.equal(name,wallet.name)
    assert.deepEqual(authority,pending)
    const policy=checkRotation(wallet,authority,controls)
    assert.deepEqual(policy.devices,[admin(publicKey(seed))])
    assert(!devices.some(d=>d.key===policy.devices[0].key))
    material=[seed,files,controls.controller,controls.successor]
    return fileKey(files)
  })
  assert(material.every(key=>!key.some(Boolean)))
  const manifest=await openManifest(restored,did,plan.id,record)
  const recovered=await openFile(restored,did,manifest,async()=>assert.fail('Unexpected external record.'))
  assert.equal(await recovered.text(),'private data')
  await assert.rejects(draft.install(async()=>{}),/no longer available/)
})

test('a kit requires two different shares from one set and omits live controller and device secrets',async()=>{
  const wallet=fixture()
  const {archive,shares}=await prepareKit(wallet)
  const alternate=await prepareKit(wallet)
  const [a,b,c]=shares
  for(const subset of [[a],[a,a],[a,b,c],[a,alternate.shares[1]]]){
    await assert.rejects(openKit(archive,subset))
  }
  const ciphertext=(archive.ciphertext[0]==='A'?'B':'A')+archive.ciphertext.slice(1)
  await assert.rejects(openKit({...archive,ciphertext},[a,b]))
  for(const subset of [[a,b],[b,c],[c,a]]){
    const draft=await openKit(archive,subset)
    draft.close()
    await assert.rejects(draft.install(async()=>{}),/no longer available/)
  }
  const payload=await open(archive,[a,b])
  for(const key of [wallet.controller,wallet.seed])assert(!JSON.stringify(payload).includes(encode(key)))
  for(const key of [wallet.controller,wallet.seed,wallet.files,wallet.successor])assert(!JSON.stringify(archive).includes(encode(key)))
})

test('a restore may drop retired providers but cannot introduce new destinations or change an approved retry',async()=>{
  const wallet=fixture()
  const {archive,shares}=await prepareKit(wallet)
  const draft=await openKit(archive,shares.slice(0,2))
  const save=async()=>assert.fail('Unexpected install attempt.')
  await assert.rejects(draft.install(save,['https://untrusted.example']),/Unexpected provider/)
  await assert.rejects(draft.install(async()=>{throw Error('Cancelled')} ,[]),/Cancelled/)
  await assert.rejects(draft.install(save,[service.origin]),/Reopen/)
  const local=await draft.install(async(_,authority)=>verifyAuthority(authority,wallet.authority),[])
  assert.deepEqual(local.policy.services,[])
})

test('archive encryption alone cannot authenticate a substituted snapshot or use a different successor',async()=>{
  const wallet=fixture()
  const {archive,shares}=await prepareKit(wallet)
  const {body,signature}=await open(archive,shares.slice(0,2)) as {body:Record<string,unknown>,signature:string}
  const reject=async(payload:unknown,reason:RegExp)=>{
    const kit=await seal(payload)
    await assert.rejects(openKit(kit.archive,kit.shares.slice(0,2)),reason)
  }
  await reject({body:{...body,services:[]},signature},/did not sign/)
  await reject({body,signature:sign(wallet.seed,body)},/did not sign/)
  const mismatched={...body,successor:encode(fresh())}
  await reject({body:mismatched,signature:sign(wallet.controller,mismatched)},/Wrong successor/)
  const invalid={...body,files:encode(wallet.controller)}
  await reject({body:invalid,signature:sign(wallet.controller,invalid)},/record key/)
  await reject({profile:'other-wallet',body},/Invalid DID recovery kit/)
})
