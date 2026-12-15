import {test,expect} from 'bun:test'
import {create,rotate} from '../../../packages/identity/index.ts'
import {admin,deviceKey,genesis,sign} from '../../../packages/wallet/authority.ts'
import {publication,remember} from '../../../packages/wallet/directory.ts'
import {installWallet} from './local-vault'

const fresh=()=>crypto.getRandomValues(new Uint8Array(32))

test('private installation rejects rollback and forks of a cached public head, even after expiry',async()=>{
  const controller=fresh(),successor=fresh(),device=fresh(),files=fresh()
  const devices=[admin(deviceKey(device))]
  const root=create(controller,successor)
  const current=rotate(root,successor,fresh())
  const fork=rotate(root,successor,fresh())
  const cached=publication(current,successor,[])
  const storage=new Map<string,string>()
  const pins={getItem:(key:string)=>storage.get(key)??null,setItem:(key:string,item:string)=>storage.set(key,item)}
  remember(cached,pins)
  const previous=Object.getOwnPropertyDescriptor(globalThis,'localStorage')
  Object.defineProperty(globalThis,'localStorage',{configurable:true,value:pins})
  try{
    for(const expired of [false,true]){
      if(expired){
        cached.descriptor.body.expires=Date.now()-1
        cached.descriptor.signature=sign(successor,cached.descriptor.body)
        for(const key of storage.keys())storage.set(key,JSON.stringify(cached))
      }
      for(const stale of [genesis(root,controller,devices),genesis(fork,successor,devices)])
        await expect(installWallet('Link',stale,device,files)).rejects.toThrow('Missing trusted head')
    }
    expect(device.some(Boolean)).toBe(true)
    expect(files.some(Boolean)).toBe(true)
  }finally{
    if(previous)Object.defineProperty(globalThis,'localStorage',previous)
    else Reflect.deleteProperty(globalThis,'localStorage')
  }
})

test('enrollment verifies device membership, independent keys and both controller openings before prompting',async()=>{
  const controller=fresh(),successor=fresh(),seed=fresh(),files=fresh()
  const authority=genesis(create(controller,successor),controller,[admin(deviceKey(seed))])
  await expect(installWallet('Link',authority,fresh(),files)).rejects.toThrow('no longer authorized')
  await expect(installWallet('Link',authority,seed,seed)).rejects.toThrow('independent')
  for(const wrong of [{controller: fresh(),successor},{controller,successor:fresh()}])
    await expect(installWallet('Restore',authority,seed,files,wrong)).rejects.toThrow('does not match')
  await expect(installWallet('  ',authority,seed,files)).rejects.toThrow('display name')
})
