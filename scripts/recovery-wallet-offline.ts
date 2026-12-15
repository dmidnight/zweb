// Offline extraction never contacts the wallet or publishes identity events.
import {readFile,writeFile,stat} from 'node:fs/promises'
import {open} from '../packages/identity/wallet-archive.ts'
import {verify,type Bundle} from '../packages/identity/index.ts'
import {recover} from '../packages/identity/recovery.ts'
import {decryptFile} from '../packages/dwn/index.ts'

async function input(path:string,max:number){
  const info=await stat(path)
  if(!info.isFile()||info.size>max)throw Error()
  try{return JSON.parse(await readFile(path,'utf8'))}
  catch{throw Error('Invalid file')}
}

export async function extract(paths:string[]){
  if(paths.length!==5)throw Error('Expected archive, two shares, record or DID selector and output path')
  const [archive,a,b,selector,out]=paths
  const material=await open(await input(archive,3145728),[await input(a,16384),await input(b,16384)]) as {
    profile:string,storage:string,identity?:{bundle:Bundle,shares:unknown[]}
  }
  if(material.profile!=='zweb.wallet-backup/1'||typeof material.storage!=='string'||!/^[a-zA-Z0-9_-]{43}$/.test(material.storage))throw Error()
  const opts={mode:0o600,flag:'wx'}
  if(['--history','--did-share-1','--did-share-2'].includes(selector)){
    if(!material.identity)throw Error()
    const {bundle,shares}=material.identity
    verify(bundle)
    recover(bundle,shares).fill(0)
    await writeFile(out,JSON.stringify(selector==='--history'?bundle:shares[selector==='--did-share-1'?0:1])+'\n',opts)
  }else{
    const {id,ciphertext}=await input(selector,1048576)
    const file=await decryptFile(id,ciphertext,material.storage)
    try{await writeFile(out,file.bytes,opts)}finally{file.bytes.fill(0)}
  }
}
if(import.meta.main){
  try{
    await extract(Bun.argv.slice(2))
    console.log('Recovered one plaintext file. Keep it private. This did not verify freshness or authority.')
  }catch{
    console.error('Recovery failed. Use an original kit, a supported export or selector, and a new output path. See docs/wallet-recovery.md.')
    process.exitCode=1
  }
}
