import {test,expect} from 'bun:test'
import {create,rotate} from '../../../packages/identity/index.ts'
import {admin,deviceKey,genesis,verifyAuthority} from '../../../packages/wallet/authority.ts'
import {checkSecrets,open,seal,vaultKey,wipe,wrappingKey,type Binding} from './local-seal'

const origin='https://wallet.example'
const random=()=>crypto.getRandomValues(new Uint8Array(32))

function profile(prf:boolean){
  const keys={seed:random(),files:random(),controller:random(),successor:random()}
  const device=admin(deviceKey(keys.seed))
  const authority=genesis(create(keys.controller,keys.successor),keys.controller,[device],
    [{origin:'https://private-dwn.example',pin:'sha256:'+'1'.repeat(64)}])
  const binding:Binding={did:authority.bundle.did,name:'Device',passkey:{
    id:'credential',handle:'local handle',publicKey:'verification key',backupEligible:true,counter:8,prf
  }}
  return {keys,authority,binding,device}
}

test('the profile stores only sealed authority, device and controller material',async()=>{
  const {keys,authority,binding,device}=profile(false)
  const wrap=await wrappingKey()
  const key=await vaultKey(origin,wrap,binding)
  expect(wrap.extractable).toBe(false)
  expect(key.extractable).toBe(false)
  expect(key.algorithm.name).toBe('AES-GCM')
  const row=await seal(origin,wrap,key,binding,authority,keys)
  const output=await open(origin,row,key)
  expect(output).toEqual({authority,keys,prior:[]})
  wipe(output.keys)
  for(const secret of Object.values(output.keys))expect(secret.some(Boolean)).toBe(false)
  expect(JSON.stringify(row)).not.toContain('private-dwn.example')
  for(const secret of Object.values(keys)){
    expect(secret.some(Boolean)).toBe(true)
    expect(Buffer.from(row.ciphertext).includes(Buffer.from(secret))).toBe(false)
  }
  const again=await seal(origin,wrap,key,binding,authority,keys)
  expect(again.iv).toHaveLength(12)
  expect(again.iv).not.toEqual(row.iv)
  expect(again.revision).not.toBe(row.revision)
  expect(new Uint8Array(again.ciphertext)).not.toEqual(new Uint8Array(row.ciphertext))

  // A linked device learns the next policy but no control secrets. Preserve
  // its own pinned epoch locally for historical deletion verification.
  const head=rotate(authority.bundle,keys.successor,random())
  const next=genesis(head,keys.successor,[device])
  const linked={seed:keys.seed,files:keys.files}
  const changed=await seal(origin,wrap,key,binding,next,linked,[authority])
  const restored=await open(origin,changed,key)
  expect(restored).toEqual({authority:next,keys:linked,prior:[authority]})
  expect(verifyAuthority(restored.authority,restored.prior[0]).policy.seq).toBe(0)
})

test('a passkey PRF cannot be downgraded, substituted or recovered from metadata',async()=>{
  const {keys,authority,binding}=profile(true)
  const wrap=await wrappingKey()
  const secret=random()
  const prf=secret.slice()
  const key=await vaultKey(origin,wrap,binding,prf)
  expect(prf.some(Boolean)).toBe(false)
  const row=await seal(origin,wrap,key,binding,authority,keys)
  const restored=await vaultKey(origin,wrap,binding,secret.slice())
  expect((await open(origin,row,restored)).keys).toEqual(keys)
  await expect(vaultKey(origin,wrap,binding)).rejects.toThrow()
  for(const malformed of [new Uint8Array(32),random().slice(0,31)]){
    await expect(vaultKey(origin,wrap,binding,malformed)).rejects.toThrow()
    expect(malformed.some(Boolean)).toBe(false)
  }
  const downgraded={...binding,passkey:{...binding.passkey,prf:false}}
  await expect(vaultKey(origin,wrap,downgraded,secret.slice())).rejects.toThrow()
  for(const wrong of [
    await vaultKey(origin,wrap,binding,random()),
    await vaultKey(origin,wrap,downgraded),
    await vaultKey(origin,await wrappingKey(),binding,secret.slice()),
    await vaultKey('https://second.example',wrap,binding,secret.slice())
  ])await expect(open(origin,row,wrong)).rejects.toThrow()
})

test('all cleartext metadata, ciphertext and IV are authenticated',async()=>{
  const {keys,authority,binding}=profile(false)
  const wrap=await wrappingKey()
  const key=await vaultKey(origin,wrap,binding)
  const row=await seal(origin,wrap,key,binding,authority,keys)
  const ciphertext=row.ciphertext.slice(0)
  new Uint8Array(ciphertext)[1]^=1
  const iv=row.iv.slice()
  iv[0]^=1
  await expect(open('https://wrong.example',row,key)).rejects.toThrow()
  for(const change of [{name:'Someone else'},{did:row.did+'x'},{revision:crypto.randomUUID()},{iv},{ciphertext}])
    await expect(open(origin,{...row,...change},key)).rejects.toThrow()
  for(const change of [{id:'new'},{handle:'new'},{publicKey:'new'},{counter:0},{backupEligible:false},{prf:true}])
    await expect(open(origin,{...row,passkey:{...row.passkey,...change}},key)).rejects.toThrow()
})

test('seed, file key and optional controller secrets must be independent and complete',()=>{
  const seed=random(),files=random(),controller=random(),successor=random()
  for(const invalid of [
    {seed,files:seed.slice()},{seed,files:new Uint8Array(32)},{seed:seed.slice(1),files},
    {seed,files,controller},{seed,files,successor},{seed,files,controller,successor:controller.slice()},
    {seed,files,controller:files.slice(),successor}
  ])expect(()=>checkSecrets(invalid)).toThrow()
})
