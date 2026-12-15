import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {create,keypair,seed,execute,verify,replay,hash} from './index.ts'
import {observe} from './checkpoint.ts'

test('state replay detects invalid execution even if the workspace signer attests to it',()=>{
  const key=keypair(),pin=hash(key.publicKey)
  const book=seed(key)
  assert.equal(replay(book,pin).replayed,true)
  const entry=book.events.at(-1)
  assert.ok(entry)
  entry.body.actor='atlas'
  entry.digest=hash(entry.body)
  entry.signature=key.sign(entry.body)
  book.head=entry.digest
  book.seal=key.sign({profile:book.profile,realm:book.realm,head:book.head,count:book.events.length})
  assert.equal(verify(book,pin).valid,true)
  assert.match(replay(book,pin).error??"",/Replay stopped at event 16/)
})

test('a retained receipt distinguishes a rollback and a signed fork from an extension',()=>{
  const key=keypair(),book=create(key)
  const advance=(b:typeof book,hours:number)=>execute(b,key,{id:'t'+hours,actorId:'ian',cmd:{type:'session.advance',hours},head:b.head})
  const next=advance(book,1),proof=observe(next,observe(book))
  assert.throws(()=>observe(book,proof),/conflicts/)
  assert.throws(()=>observe(advance(book,2),proof),/conflicts/)
  assert.throws(()=>observe(create(keypair()),proof),/signer/)
  assert.equal(observe(advance(next,2),proof).count,3)
})
