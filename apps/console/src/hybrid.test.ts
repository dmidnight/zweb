import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {readHistory,readProofs,reviewIntent} from './hybrid'

// Public wire-shape fixtures only. The Rust and browser drills use real signatures.
const pin={network:'test',did:'did:zwebpq:'+'c'.repeat(96),head:'d'.repeat(96),epoch:3,threshold:2}
const target={action:'approve' as const,userId:'user',origin:'https://example.org',digest:'sha256:'+'a'.repeat(64),binding:pin}

test('the exact request exported for signing must match the intended wallet action',()=>{
  const issued=Math.floor(Date.now()/1000)
  const value={
    audience:target.origin,
    body:{action:target.action,did:pin.did,digest:target.digest,head:pin.head,userId:target.userId},
    challenge:'a'.repeat(64),epoch:pin.epoch,expires:issued+120,issued,network:pin.network,
    operation:'b'.repeat(64),profile:'zweb.intent/1',purpose:'wallet.request'
  }
  const raw=JSON.stringify(value)
  assert.equal(reviewIntent(raw,target).raw,raw)
  for(const altered of [
    {...value,epoch:4},{...value,network:'other'},{...value,purpose:'wallet.any'},
    {...value,issued:issued-240,expires:issued-5},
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
  const proof={key:'a'.repeat(3968),signature:'b'.repeat(6746)}
  const make=(value:unknown)=>new File([JSON.stringify(value)],'proof.json')
  const first=make(proof)
  assert.deepEqual(await readProofs([first],1),[proof])
  await assert.rejects(readProofs([first,first],2))
  await assert.rejects(readProofs([first],2))
  await assert.rejects(readProofs([make({...proof,secret:'private'})],1))
  await assert.rejects(readProofs([make({...proof,signature:proof.signature.slice(1)})],1))
  const key=new File([new Uint8Array(64)],'private.key')
  await assert.rejects(readProofs([key],1))
  await assert.rejects(readHistory(key))
  await assert.rejects(readHistory(first))
})
