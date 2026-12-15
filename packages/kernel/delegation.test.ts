import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {p256} from '@noble/curves/p256'
import {bytesToHex,hexToBytes} from '@noble/hashes/utils'
import {hash} from './index.ts'
import {machineId,verifyProof} from './delegation.ts'

test('workload proofs bind the origin, endpoint, request, actor and expiry',()=>{
  const secret=p256.utils.randomPrivateKey()
  const publicKey=bytesToHex(p256.getPublicKey(secret,true))
  const origin='https://example.invalid',path='/api/machine/command'
  const type='web5.machine.v1',body={id:'q',realm:'example',head:'h',cmd:{type:'work.claim'}}
  const now='2026-12-14T16:00:00.000Z',expiresAt='2026-12-14T16:01:00.000Z'
  const digest=hash([type,origin,path,body,expiresAt])
  const signature=bytesToHex(p256.sign(hexToBytes(digest.slice(7)),secret,{lowS:true}).toCompactRawBytes())
  const proof={type,userId:machineId(publicKey),publicKey,origin,expiresAt,digest,signature}
  assert.ok(verifyProof(proof,origin,path,body,now))
  assert.throws(()=>verifyProof(proof,origin+'/changed',path,body,now))
  assert.throws(()=>verifyProof(proof,origin,path+'/changed',body,now))
  assert.throws(()=>verifyProof(proof,origin,path,{...body,id:'changed'},now))
  assert.throws(()=>verifyProof({...proof,userId:'another'},origin,path,body,now))
  assert.throws(()=>verifyProof({...proof,signature:'01'.repeat(64)},origin,path,body,now))
  assert.throws(()=>verifyProof(proof,origin,path,body,expiresAt))
})
