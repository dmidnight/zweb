import {test,expect} from 'bun:test'
import {pub,verify as verifySignature} from '../pq/index.ts'
import {create,rotate,verify} from './index.ts'
import {lock,unlock,signSave} from './kit.ts'

const a=new Uint8Array(32).fill(1)
const b=new Uint8Array(32).fill(2)
const c=new Uint8Array(32).fill(3)
const bundle=create(a,b)
const rotated=rotate(bundle,b,c)
const wrappingKey=(length=256,extractable=false)=>crypto.subtle.generateKey({name:'AES-GCM',length},extractable,['encrypt','decrypt'])

test('current keys round trip in independent randomized encrypted files',async()=>{
  const key=await wrappingKey()
  const one=await lock(bundle,a,key)
  const two=await lock(bundle,a,key)
  expect(one.iv).not.toEqual(two.iv)
  expect(one.ciphertext).not.toEqual(two.ciphertext)
  expect(await unlock(bundle,JSON.parse(JSON.stringify(one)),key)).toEqual(a)
  expect(await unlock(rotated,await lock(rotated,b,key),key)).toEqual(b)
})

test('unlock rejects wrong wallet, malformed parameters, edits and cross-version substitution',async()=>{
  const key=await wrappingKey()
  const file=await lock(bundle,a,key)
  await expect(lock(bundle,a,await wrappingKey(128))).rejects.toThrow()
  await expect(lock(bundle,a,await wrappingKey(256,true))).rejects.toThrow()
  await expect(lock(bundle,b,key)).rejects.toThrow()
  await expect(unlock(bundle,file,await wrappingKey())).rejects.toThrow()
  await expect(unlock(rotated,file,key)).rejects.toThrow()
  await expect(unlock(rotated,{...file,head:verify(rotated).head},key)).rejects.toThrow('Could not unlock')
  for(const patch of [{extra:true},{kdf:'unknown'},{iterations:1},{salt:'a'},{iv:'a'},{ciphertext:'A'.repeat(64)}]){
    await expect(unlock(bundle,{...file,...patch},key)).rejects.toThrow()
  }
})

test('only the current key signs save for the exact wallet and publication decision',()=>{
  const {head,did}=verify(rotated)
  const previous=verify(bundle).head
  const origin='https://wallet.example'
  const user='owner'
  expect(()=>signSave(rotated,a,origin,user,previous,false)).toThrow()
  const signature=Buffer.from(signSave(rotated,b,origin,user,previous,false),'base64url')
  const payload=['zweb.solo.save/1',origin,user,did,head,previous,false]
  const valid=(parts:unknown[])=>verifySignature(pub(b),Buffer.from(JSON.stringify(parts)),signature)
  expect(valid(payload)).toBe(true)
  for(let i=0;i<payload.length;i++){
    const changed=payload.slice()
    changed[i]=i===6?true:'changed'
    expect(valid(changed)).toBe(false)
  }
})
