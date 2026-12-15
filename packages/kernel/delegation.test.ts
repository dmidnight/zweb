import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {jwk,sign} from '../pq/index.ts'
import {bytes,hash} from './index.ts'
import {machineId,verifyProof} from './delegation.ts'

test('workload proofs bind the origin, endpoint, request, actor and expiry',()=>{
  const secret=crypto.getRandomValues(new Uint8Array(32))
  const publicKey=jwk(secret).pub
  const origin='https://example.invalid',path='/api/machine/command'
  const type='zweb.machine/1',body={id:'q',realm:'example',head:'h',cmd:{type:'work.claim'}}
  const now='2026-12-14T16:00:00.000Z',expiresAt='2026-12-14T16:01:00.000Z'
  const transcript=[type,origin,path,body,expiresAt]
  const digest=hash(transcript)
  const signature=Buffer.from(sign(secret,bytes(transcript))).toString('base64url')
  assert.equal(publicKey.length,2603)
  assert.equal(signature.length,4412)
  const proof={type,userId:machineId(publicKey),publicKey,origin,expiresAt,digest,signature}
  assert.ok(verifyProof(proof,origin,path,body,now))
  assert.throws(()=>verifyProof(proof,origin+'/changed',path,body,now))
  assert.throws(()=>verifyProof(proof,origin,path+'/changed',body,now))
  assert.throws(()=>verifyProof(proof,origin,path,{...body,id:'changed'},now))
  assert.throws(()=>verifyProof({...proof,userId:'another'},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,signature:'01'.repeat(64)},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,publicKey:publicKey+'='},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,signature:signature+'='},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,signature:(signature[0]==='A'?'B':'A')+signature.slice(1)},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,type:'web5.machine.v1'},origin,path,body,now))
  assert.throws(()=>verifyProof(proof,origin,path,body,expiresAt))
})
