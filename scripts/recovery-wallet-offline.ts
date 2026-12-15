// Offline decryption of a drive export. Never contacts a wallet or a DWN.
import {link,mkdtemp,open as file,readFile,rm,stat,type FileHandle} from 'node:fs/promises'
import {dirname,join} from 'node:path'
import {open} from '../packages/identity/wallet-archive.ts'
import {decodeSecret,validateBackup} from '../apps/console/src/wallet-backup.ts'
import {chunkBytes,maxManifestBytes,openFileChunks,openManifest} from '../packages/dwn/drive.ts'

async function input(path:string,max:number){
  const info=await stat(path)
  if(!info.isFile()||info.size>max)throw Error('Invalid file.')
  try{return JSON.parse(await readFile(path,'utf8'))}
  catch{throw Error('Invalid file.')}
}

function check(ok:boolean){
  if(!ok)throw Error('Invalid drive export.')
}

// The wallet emits compact JSON in traversal order. Consume only the next
// expected member and cap each string before decoding it. Never build a
// dictionary of all ciphertexts or accept duplicate/extra object keys.
async function* plaintext(source:FileHandle,key:CryptoKey,account:string){
  const buffer=Buffer.alloc(65536)
  let pending=''
  async function more(){
    const {bytesRead}=await source.read(buffer)
    pending+=buffer.toString('latin1',0,bytesRead)
    return bytesRead>0
  }
  async function literal(s:string){
    while(pending.length<s.length)check(await more())
    check(pending.startsWith(s))
    pending=pending.slice(s.length)
  }
  async function value(limit:number){
    let result=''
    for(;;){
      const end=pending.indexOf('"')
      check(result.length+(end<0?pending.length:end)<=limit)
      if(end>=0){
        result+=pending.slice(0,end)
        pending=pending.slice(end+1)
        return result
      }
      result+=pending
      pending=''
      check(await more())
    }
  }
  const metadataLimit=Math.ceil(maxManifestBytes*4/3)
  const chunkLimit=Math.ceil((chunkBytes+36)*4/3)
  await literal('{"id":"')
  const id=await value(71)
  await literal(',"ciphertext":"')
  const ciphertext=await value(metadataLimit)
  await literal(',"chunks":{')
  let separator=''
  async function next(hash:string,limit:number){
    await literal(separator+'"'+hash+'":"')
    separator=','
    return value(limit)
  }
  const manifest=await openManifest(key,account,id,ciphertext,hash=>next(hash,metadataLimit))
  yield* openFileChunks(key,account,manifest,hash=>next(hash,chunkLimit))
  await literal('}}')
  check(!pending.length && !await more())
}

// Stage on the destination volume. A hard link publishes only a completely
// authenticated result, and fails atomically if the destination already exists.
async function recover(source:FileHandle,key:CryptoKey,account:string,out:string){
  const dir=await mkdtemp(join(dirname(out),'.zweb-recovery-'))
  const path=join(dir,'plaintext')
  try{
    const result=await file(path,'wx',0o600)
    try{
      for await(const bytes of plaintext(source,key,account)){
        try{await result.writeFile(bytes)}
        finally{bytes.fill(0)}
      }
      await result.sync()
    }finally{await result.close()}
    await link(path,out)
  }finally{await rm(dir,{recursive:true,force:true})}
}

export async function extract(paths:string[]){
  if(paths.length!==5)throw Error('Expected archive, two shares, drive export and new output path.')
  const [archive,a,b,record,out]=paths
  const backup=validateBackup(await open(await input(archive,3145728),[await input(a,16384),await input(b,16384)]))
  const account=backup.account.userId
  const raw=decodeSecret(backup.storage)
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']).finally(()=>raw.fill(0))
  const source=await file(record,'r')
  try{
    check((await source.stat()).isFile())
    await recover(source,key,account,out)
  }finally{await source.close()}
}
if(import.meta.main){
  try{
    await extract(Bun.argv.slice(2))
    console.log('Recovered a plaintext file. Keep it private. Check its freshness independently.')
  }catch{
    console.error('Recovery failed. Use the archive, two different shares, an encrypted drive export and a new output path. See docs/wallet-recovery.md.')
    process.exitCode=1
  }
}
