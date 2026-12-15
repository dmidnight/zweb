// Offline decryption of a drive export. Never contacts a wallet or a DWN.
import {readFile,writeFile,stat} from 'node:fs/promises'
import {open} from '../packages/identity/wallet-archive.ts'
import {decodeSecret,validateBackup} from '../apps/console/src/wallet-backup.ts'
import {openManifest,openFile,maxFileBytes} from '../packages/dwn/drive.ts'

async function input(path:string,max:number){
  const info=await stat(path)
  if(!info.isFile()||info.size>max)throw Error('Invalid file.')
  try{return JSON.parse(await readFile(path,'utf8'))}
  catch{throw Error('Invalid file.')}
}

export async function extract(paths:string[]){
  if(paths.length!==5)throw Error('Expected archive, two shares, drive export and new output path.')
  const [archive,a,b,record,out]=paths
  const backup=validateBackup(await open(await input(archive,3145728),[await input(a,16384),await input(b,16384)]))
  const account=backup.account.userId
  const raw=decodeSecret(backup.storage)
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']).finally(()=>raw.fill(0))
  const {id,ciphertext,chunks}=await input(record,Math.ceil(maxFileBytes*4/3)+1048576)
  const manifest=await openManifest(key,account,id,ciphertext)
  if(!chunks||typeof chunks!=='object'||Array.isArray(chunks)||Object.keys(chunks).length!==manifest.chunks.length||
    !manifest.chunks.every(hash=>Object.hasOwn(chunks,hash)&&typeof chunks[hash]==='string'))throw Error('Invalid drive export.')
  const file=await openFile(key,account,manifest,async hash=>chunks[hash])
  const bytes=new Uint8Array(await file.arrayBuffer())
  try{await writeFile(out,bytes,{mode:0o600,flag:'wx'})}
  finally{bytes.fill(0)}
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
