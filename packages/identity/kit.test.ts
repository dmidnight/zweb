import {test,expect} from 'bun:test'
import {ed25519} from '@noble/curves/ed25519'
import {create,rotate,verify} from './index.ts'
import {lock,unlock,signSave} from './kit.ts'

const a=new Uint8Array(32).fill(1)
const b=new Uint8Array(32).fill(2)
const c=new Uint8Array(32).fill(3)
const bundle=create(a,b)
const rotated=rotate(bundle,b,c)
const phrase='test only 🔑 offline passphrase'

test('current keys round trip in independent randomized encrypted files',async()=>{
  const one=await lock(bundle,a,phrase)
  const two=await lock(bundle,a,phrase)
  expect(one.iv).not.toEqual(two.iv)
  expect(one.salt).not.toEqual(two.salt)
  expect(one.ciphertext).not.toEqual(two.ciphertext)
  expect(await unlock(bundle,JSON.parse(JSON.stringify(one)),phrase)).toEqual(a)
  expect(await unlock(rotated,await lock(rotated,b,phrase),phrase)).toEqual(b)
})

test('unlock rejects wrong password, malformed parameters, edits and cross-version substitution',async()=>{
  const file=await lock(bundle,a,phrase)
  await expect(lock(bundle,a,'short')).rejects.toThrow()
  await expect(lock(bundle,b,phrase)).rejects.toThrow()
  await expect(unlock(bundle,file,phrase+'!')).rejects.toThrow()
  await expect(unlock(rotated,file,phrase)).rejects.toThrow()
  await expect(unlock(rotated,{...file,head:verify(rotated).head},phrase)).rejects.toThrow('Could not unlock')
  for(const patch of [{extra:true},{kdf:'unknown'},{iterations:1},{salt:'a'},{iv:'a'},{ciphertext:'A'.repeat(64)}]){
    await expect(unlock(bundle,{...file,...patch},phrase)).rejects.toThrow()
  }
})

test('only the current key signs save for the exact wallet and publication decision',()=>{
  const {head,did}=verify(rotated)
  const previous=verify(bundle).head
  const origin='https://wallet.example'
  const user='owner'
  expect(()=>signSave(rotated,a,origin,user,previous,false)).toThrow()
  const signature=Buffer.from(signSave(rotated,b,origin,user,previous,false),'base64url')
  const payload=['web5.portable.v1',origin,user,did,head,previous,false]
  const valid=(parts:unknown[])=>ed25519.verify(signature,Buffer.from(JSON.stringify(parts)),ed25519.getPublicKey(b))
  expect(valid(payload)).toBe(true)
  for(let i=0;i<payload.length;i++){
    const changed=payload.slice()
    changed[i]=i===6?true:'changed'
    expect(valid(changed)).toBe(false)
  }
})
