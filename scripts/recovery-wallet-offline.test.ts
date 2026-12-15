import {test,expect} from 'bun:test'
import {mkdtemp,readFile,rm,stat,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {newStorageSecret,seal} from '../packages/identity/wallet-archive.ts'
import {create} from '../packages/identity/index.ts'
import {split} from '../packages/identity/recovery.ts'
import {encryptFile,recordID} from '../packages/dwn/index.ts'
import {extract} from './recovery-wallet-offline.ts'

test('offline recovery needs no host, rejects duplicates, tampering and overwriting',async()=>{
  const dir=await mkdtemp(join(tmpdir(),'zweb-backup-'))
  try{
    const storage=newStorageSecret(),next=crypto.getRandomValues(new Uint8Array(32))
    const bundle=create(crypto.getRandomValues(new Uint8Array(32)),next),didParts=split(bundle,next).slice(0,2)
    const {archive,shares}=await seal({profile:'zweb.wallet-backup/1',storage,identity:{bundle,shares:didParts}})
    const bytes=crypto.getRandomValues(new Uint8Array(22))
    const ciphertext=await encryptFile('example.txt',bytes,storage)
    const id=recordID(ciphertext)
    const paths=await Promise.all([archive,...shares.slice(0,2),{ciphertext,id},{ciphertext,id:'sha256:invalid'}].map(async(value,i)=>{
      const path=join(dir,String(i));await writeFile(path,JSON.stringify(value));return path
    }))
    const base=paths.slice(0,3),result=join(dir,'output')
    await expect(extract([paths[0],paths[1],paths[1],paths[3],result])).rejects.toThrow()
    await expect(extract([...base,paths[4],result])).rejects.toThrow()
    await extract([...base,paths[3],result])
    expect(new Uint8Array(await readFile(result))).toEqual(bytes)
    expect((await stat(result)).mode & 0o077).toBe(0)
    await expect(extract([...base,'--history',result])).rejects.toThrow()
    for(const [selector,value] of [['--history',bundle],['--did-share-1',didParts[0]],['--did-share-2',didParts[1]]] as const){
      await extract([...base,selector,result+selector])
      expect(JSON.parse(await readFile(result+selector,'utf8'))).toEqual(value)
    }
  }finally{await rm(dir,{recursive:true,force:true})}
})
