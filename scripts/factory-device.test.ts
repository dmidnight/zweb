import { expect, test } from 'bun:test'
import { machineId, verifyProof } from '../packages/kernel/delegation.ts'
import { client } from './decisive-client.ts'
import { fixtureSigner, verifyFixtureSignature } from './fixture-signature.ts'
import { newSecret, publicKey, signRequest } from './workload.ts'

test('fixture keys can be restored without exposing their seeds in serialized evidence', () => {
  const key = fixtureSigner()
  const seed = Buffer.from(key.seed, 'base64url')
  const restored = fixtureSigner(seed)
  seed.fill(0)
  expect(restored.publicKey).toBe(key.publicKey)
  expect(JSON.parse(JSON.stringify(restored))).toEqual({ publicKey: key.publicKey })
  expect(verifyFixtureSignature(key.publicKey, {a: 1, b: 2}, restored.sign({b: 2, a: 1}))).toBe(true)
  expect(() => fixtureSigner(seed)).toThrow()
  expect(() => fixtureSigner(new Uint8Array(31).fill(1))).toThrow()
})

test('factory approvals bind every device transcript field to the original enrolled key', () => {
  const origin = 'http://localhost:4180'
  const wallet = client(origin)
  const enrollment = wallet.credential('register', {
    requestId: 'start', options: { user: { id: 'example' }, challenge: 'enrollment' }
  })
  const requestId = 'next'
  const challenge = 'approval'
  const { response, devicePublicKey, deviceSignature } = wallet.credential('approve', {
    requestId, options: { challenge }
  })
  expect(devicePublicKey).toBe(enrollment.devicePublicKey)
  const transcript = ['zweb.device/1', origin, 'approve', requestId, challenge, response, devicePublicKey]
  const verify = (value: unknown) => verifyFixtureSignature(enrollment.devicePublicKey, value, deviceSignature)
  expect(verify(transcript)).toBe(true)
  for (const index of transcript.keys()) {
    expect(verify(transcript.with(index, 'changed'))).toBe(false)
  }
  expect(verifyFixtureSignature(fixtureSigner().publicKey, transcript, deviceSignature)).toBe(false)
})

test('workload requests require a fresh seed, exact route and complete unsigned fields',()=>{
  const seed=newSecret(),origin='https://worker.invalid',path='/api/machine/command'
  const fields={realm:'org',head:'snapshot',id:'step',cmd:{type:'case.act',caseId:'release'}}
  const {proof}=signRequest(seed,origin,path,fields)
  const now=new Date().toISOString()
  expect(proof.type).toBe('zweb.machine/1')
  expect(proof.userId).toBe(machineId(publicKey(seed)))
  expect(verifyProof(proof,origin,path,fields,now)).toBe(true)
  expect(()=>verifyProof(proof,origin,path,{...fields,head:'different'},now)).toThrow()
  expect(()=>signRequest(seed,origin,path,{...fields,proof})).toThrow()
  expect(()=>signRequest(seed,origin,'/api/org/command',fields)).toThrow()
  expect(()=>signRequest('01'.repeat(32),origin,path,fields)).toThrow()
})
