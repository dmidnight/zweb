import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {readHistory,readProofs,reviewIntent} from './witnessed'

// Public wire-shape fixtures only. The Rust and browser drills use real signatures.
const pin={network:'test',did:'did:zwebpq:'+'c'.repeat(96),head:'d'.repeat(96),epoch:3,threshold:2}
const target={action:'approve' as const,userId:'user',origin:'https://example.org',digest:'sha256:'+'a'.repeat(64),binding:pin}

test('the exact request exported for signing must match the intended wallet action',()=>{
  const issued=Math.floor(Date.now()/1000)
  const value={
    audience:target.origin,
    body:{action:target.action,did:pin.did,digest:target.digest,head:pin.head,userId:target.userId},
    challenge:'a'.repeat(64),epoch:pin.epoch,expires:issued+120,issued,network:pin.network,
    operation:'b'.repeat(64),profile:'zweb.intent/2',purpose:'wallet.request'
  }
  const raw=JSON.stringify(value)
  assert.equal(reviewIntent(raw,target).raw,raw)
  for(const altered of [
    {...value,profile:'zweb.intent/1'},{...value,epoch:4},{...value,network:'other'},{...value,purpose:'wallet.any'},
    {...value,issued:issued-240,expires:issued-5},{...value,issued:issued+90,expires:issued+120},
    {...value,body:{...value.body,action:'bind'}},
    {...value,body:{...value.body,userId:'other'}},
    {...value,body:{...value.body,digest:'f'.repeat(64)}},
    {...value,body:{...value.body,head:'a'.repeat(96)}},
    {...value,body:{...value.body,did:'did:zwebpq:'+'a'.repeat(96)}}
  ])assert.throws(()=>reviewIntent(JSON.stringify(altered),target))
  assert.throws(()=>reviewIntent(raw.replace('{','{"epoch":4,'),target))
  assert.throws(()=>reviewIntent(raw+'\n',target))
})

test('only distinct, complete public proofs are forwarded to the service',async()=>{
  const proof={key:'a'.repeat(3904),signature:'b'.repeat(6618)}
  const make=(value:unknown)=>new File([JSON.stringify(value)],'proof.json')
  const first=make(proof)
  assert.deepEqual(await readProofs([first],1),[proof])
  await assert.rejects(readProofs([],0))
  await assert.rejects(readProofs([make({...proof,key:'0'.repeat(3904)})],1))
  await assert.rejects(readProofs([first,first],2))
  await assert.rejects(readProofs([first],2))
  await assert.rejects(readProofs([make({...proof,secret:'private'})],1))
  await assert.rejects(readProofs([make({...proof,signature:proof.signature.slice(1)})],1))
  await assert.rejects(readProofs([make({key:'a'.repeat(3968),signature:'b'.repeat(6746)})],1))
  const key=new File([new Uint8Array(32)],'private.key')
  await assert.rejects(readProofs([key],1))
  await assert.rejects(readHistory(key))
  await assert.rejects(readHistory(first))
})

test('the signing group DID commits to the exact ML-DSA inception profile',async()=>{
  const keys=Array.from('abcdef1',c=>c.repeat(3904))
  const policy={
    current:{keys:keys.slice(0,1),threshold:1},
    recovery:{keys:keys.slice(1,3),threshold:2},
    successor:'e'.repeat(96),
    witnesses:{keys:keys.slice(3),threshold:3}
  }
  const intent={
    audience:'zweb.identity/2',body:{policy,previous:''},challenge:'a'.repeat(64),epoch:1,
    expires:200,issued:100,network:'test',operation:'b'.repeat(64),profile:'zweb.intent/2',purpose:'identity.incept'
  }
  const proofs=keys.slice(0,6).map(key=>({key,signature:'c'.repeat(6618)}))
  const file=(event:unknown)=>new File([JSON.stringify([event])],'history.json')
  const head=new Bun.CryptoHasher('sha384').update(JSON.stringify(['zweb.identity.head/2',intent])).digest('hex')
  const {binding}=await readHistory(file({intent,proofs}))
  assert.deepEqual(binding,{did:'did:zwebpq:'+head,head,epoch:1,network:'test',threshold:1})
  for(const altered of [
    {intent:{...intent,profile:'zweb.intent/1'},proofs},
    {intent:{...intent,audience:'zweb.identity/1'},proofs},
    {intent,proofs:[...proofs,proofs[0]]},
    {intent,proofs:[{...proofs[0],key:'a'.repeat(3968)},...proofs.slice(1)]}
  ])await assert.rejects(readHistory(file(altered)))
})
