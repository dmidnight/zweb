import {test,expect} from 'bun:test'
import {mkdtemp,readFile,rm,stat,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {hkdfSync,randomBytes} from 'node:crypto'
import {seal} from '../packages/identity/wallet-archive.ts'
import {createRecovery,recoverySeed,validateBackup} from '../apps/console/src/wallet-backup.ts'
import {sealFile,chunkBytes} from '../packages/dwn/drive.ts'
import {recordID} from '../packages/dwn/index.ts'
import {extract} from './recovery-wallet-offline.ts'

const origin='https://wallet.example'
const secret=()=>randomBytes(32).toString('base64url')

test('each wallet authority is bound to its storage key, account, service and independent entropy',async()=>{
  const userId=secret(),storage=secret()
  const kit=createRecovery(origin,userId,storage)
  const {account}=kit
  const seed=await recoverySeed(kit)
  const expected=hkdfSync('sha512',Buffer.from(storage,'base64url'),Buffer.from(account.salt,'base64url'),
    JSON.stringify(['zweb.recovery.seed/2',origin,userId]),32)
  expect(seed).toEqual(new Uint8Array(expected))
  for(const changed of [createRecovery(origin,userId,storage),{...kit,storage:secret()},
    {...kit,account:{...account,userId:secret()}},{...kit,account:{...account,origin:'https://other.example'}}]){
    expect(await recoverySeed(changed)).not.toEqual(seed)
  }
  expect(()=>validateBackup(kit,'https://other.example')).toThrow()
  for(const changed of [{...kit,profile:'unknown'}, {...kit,storage:'A'.repeat(43)}, {...kit,extra:true},
    {...kit,account:{...account,origin:'http://wallet.example'}},{...kit,account:{...account,salt:'invalid'}}]){
    expect(()=>validateBackup(changed)).toThrow()
  }
})

for(const size of [22,chunkBytes+1])test('offline drive recovery authenticates '+size+' bytes and refuses overwrite',async()=>{
  const dir=await mkdtemp(join(tmpdir(),'zweb-backup-'))
  try{
    const account=secret(),storage=randomBytes(32)
    const key=await crypto.subtle.importKey('raw',new Uint8Array(storage),'AES-GCM',false,['encrypt'])
    const kit=createRecovery(origin,account,storage.toString('base64url'))
    const {archive,shares}=await seal(kit)
    const bytes=new Uint8Array(randomBytes(size))
    const records=await sealFile(key,account,new File([bytes],'example.txt'))
    const ciphertext=records.pop()!
    const chunks=Object.fromEntries(records.map(c=>[recordID(c),c]))
    const record={id:recordID(ciphertext),ciphertext,chunks}
    const mismatched=await seal({...kit,account:{...kit.account,userId:secret()}})
    const paths=await Promise.all([archive,...shares,record,{...record,id:'sha256:invalid'},
      {...record,chunks:records.length?{...chunks,[recordID(records[0])]:ciphertext}:{extra:ciphertext}},
      mismatched.archive,...mismatched.shares].map(async(value,i)=>{
      const path=join(dir,String(i))
      await writeFile(path,JSON.stringify(value))
      return path
    }))
    const result=join(dir,'output')
    for(const indices of [[0,1,1,4],[0,1,2,5],[0,1,2,6],[7,8,9,4]]){
      await expect(extract([...indices.map(i=>paths[i]),result])).rejects.toThrow()
    }
    for(const [i,j] of [[1,2],[1,3],[2,3]]){
      const out=result+i+j
      const args=[paths[0],paths[i],paths[j],paths[4],out]
      await extract(args)
      expect(new Uint8Array(await readFile(out))).toEqual(bytes)
      expect((await stat(out)).mode & 0o077).toBe(0)
      await expect(extract(args)).rejects.toThrow()
    }
    await expect(stat(result)).rejects.toThrow()
  }finally{await rm(dir,{recursive:true,force:true})}
})
