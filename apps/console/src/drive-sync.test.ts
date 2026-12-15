import {test,expect} from 'bun:test'
import {fixtureSigner} from '../../../scripts/fixture-signature.ts'
import {chunkBytes,chunkPrefix,chunksPerPage,indexPrefix,manifestPrefix,prepareFile,type PlannedRecord} from '../../../packages/dwn/drive.ts'
import {type RecordItem} from '../../../packages/dwn/index.ts'
import {syncDrive,deletionGroups,deletionIds,downloadChunks,downloadFiles,encryptedChunks,encryptedBackup,type Entry,type LocalSource} from './drive-sync'

const account='wallet-test',origin='https://drive.example'
const key=()=>crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])

// Re-encrypt from the same slices on demand. Neither the fixture nor the
// wallet reader needs to hold the full source or ciphertext in memory.
async function withNode(plan:PlannedRecord[],run:(node:{
  deleted:Set<string>,reads:string[][],corrupt:Set<string>,source:LocalSource,pins:Map<string,string>
})=>Promise<void>){
  const signer=fixtureSigner()
  const publicKeyJwk={kty:'AKP',alg:'ML-DSA-65',pub:signer.publicKey} as const
  const reads:string[][]=[],deleted=new Set<string>(),corrupt=new Set<string>()
  const items=new Map<string,RecordItem&{prefix:string}>()
  const plans=new Map(plan.map(p=>[p.id,p]))
  const createdAt=new Date().toISOString()
  function row(p:PlannedRecord,seq:number,deleted:boolean,prefix:string){
    const item={id:p.id,bytes:p.bytes,createdAt,seq,deleted}
    const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',at:createdAt,origin,account,...item}
    return {...item,prefix,receipt:{body,publicKeyJwk,signature:signer.sign(body)}}
  }
  for(const [i,p] of plan.entries()) {
    const prefix=p.bytes>32768?chunkPrefix:Buffer.from(await p.read(),'base64url').subarray(0,8).toString('base64url')
    items.set(p.id,row(p,i+1,false,prefix))
  }
  const fetch=async(path:string,options:RequestInit)=>{
    const {id,ids,after,limit}=JSON.parse(String(options.body))
    if(path==='/api/dwn/list'){
      const list=[...items.values()].filter(item=>!deleted.has(item.id))
      for(const [i,id] of [...deleted].entries())list.push(row(plans.get(id)!,items.size+i+1,true,''))
      const rest=list.filter(item=>item.seq>after)
      return Response.json({items:rest.slice(0,limit),more:rest.length>limit,cursor:rest.slice(0,limit).at(-1)?.seq??after,
        publicKeyJwk,storageMode:'self-hosted',quotaBytes:null,usedBytes:list.reduce((n,r)=>n+(r.deleted?0:r.bytes),0)})
    }
    expect(path).toBe('/api/dwn/read')
    const page:string[]=ids??[id]
    reads.push(page)
    expect(page.length).toBeLessThanOrEqual(256)
    expect(page.reduce((n,id)=>n+items.get(id)!.bytes,0)).toBeLessThanOrEqual(4*1024*1024)
    const records=await Promise.all(page.map(async id=>{
      const ciphertext=await plans.get(id)!.read()
      return {...items.get(id),ciphertext:corrupt.has(id)?(ciphertext[0]==='Z'?'Y':'Z')+ciphertext.slice(1):ciphertext}
    }))
    return Response.json(id?records[0]:{items:records})
  }
  const pins=new Map<string,string>()
  const source:LocalSource={
    scope:()=>({account,origin,publicKeyJwk}),
    list:async body=>(await fetch('/api/dwn/list',{body:JSON.stringify(body)})).json(),
    read:async body=>(await fetch('/api/dwn/read',{body:JSON.stringify(body)})).json(),
    readMany:async body=>(await fetch('/api/dwn/read',{body:JSON.stringify(body)})).json()
  }
  const globals={fetch,location:{origin},localStorage:{getItem:pins.get.bind(pins),setItem:pins.set.bind(pins)}}
  const saved=Object.keys(globals).map(name=>[name,Object.getOwnPropertyDescriptor(globalThis,name)] as const)
  try {
    for(const [name,value] of Object.entries(globals))Object.defineProperty(globalThis,name,{value,configurable:true})
    await run({deleted,reads,corrupt,source,pins})
  } finally {
    for(const [name,descriptor] of saved) {
      if(descriptor)Object.defineProperty(globalThis,name,descriptor)
      else Reflect.deleteProperty(globalThis,name)
    }
  }
}

test('local drive pins the wallet receipt key and keeps every read off the hosted API',async()=>{
  const aes=await key()
  const plan=await prepareFile(aes,account,new File(['private'],'note'),'note','note')
  await withNode(plan,async({source,pins,deleted})=>{
    let requests=0
    Object.defineProperty(globalThis,'fetch',{configurable:true,value:()=>{requests++;throw Error('Network disabled')}})
    await expect(syncDrive('did:zweb:solo:test',aes)).rejects.toThrow('unlocked local wallet')
    pins.set('zweb.storage.pin/'+account,'unrelated-hosted-key')
    const initial=await syncDrive(account,aes,undefined,undefined,source)
    const drive=await syncDrive(account,aes,initial)
    const [entry]=drive.files.values()
    expect(entry.path).toBe('note')
    for await(const {blob} of downloadFiles(aes,drive,[entry]))expect(await blob.text()).toBe('private')
    expect((await encryptedBackup(drive,entry)).id).toBe(entry.item.id)
    const wrongKey={...source,scope:()=>({...source.scope(),publicKeyJwk:{
      ...source.scope().publicKeyJwk,pub:fixtureSigner().publicKey
    }})}
    await expect(syncDrive(account,aes,undefined,undefined,wrongKey)).rejects.toThrow('signing key')
    await expect(syncDrive('other',aes,drive)).rejects.toThrow('another wallet')
    const ids=deletionIds([entry])
    for(const id of ids)deleted.add(id)
    expect((await syncDrive(account,aes,drive,ids)).records.size).toBe(0)
    expect(requests).toBe(0)
    expect(pins.get('zweb.storage.pin/'+account)).toBe('unrelated-hosted-key')
  })
})

test('indexed sync, streamed download and ordered ciphertext export cross many read pages',async()=>{
  const aes=await key()
  const size=chunksPerPage*chunkBytes+1
  const file={name:'archive',size,slice:(start:number,end:number)=>new Blob([new Uint8Array(end-start).fill(1+start/chunkBytes)])} as File
  const plan=await prepareFile(aes,account,file,'nested/archive')
  await withNode(plan,async({reads,corrupt,deleted})=>{
    const drive=await syncDrive(account,aes)
    expect(drive.warning).toBe('')
    expect(drive.packages).toHaveLength(0)
    const [entry]=drive.files.values()
    expect(entry.item.prefix).toBe(manifestPrefix)
    expect(entry.indexes.map(id=>drive.records.get(id)?.prefix)).toEqual([indexPrefix,indexPrefix])
    expect(reads.flat()).toEqual([entry.item.id,...entry.indexes])
    reads.length=0
    let length=0,prev:Uint8Array|undefined
    for await(const bytes of downloadChunks(aes,drive,entry)){
      if(!length)expect(reads.length).toBe(1)
      if(prev)expect(prev[0]).toBe(0)
      expect(bytes[0]).toBe(1+length/chunkBytes)
      expect(bytes.at(-1)).toBe(bytes[0])
      length+=bytes.length
      prev=bytes
    }
    expect(length).toBe(size)
    expect(prev?.[0]).toBe(0)
    expect(reads.flat()).toEqual([entry.item.id,...entry.indexes,...entry.chunks])
    expect(reads.length).toBeGreaterThan(2)
    const exported=encryptedChunks(drive,entry)
    const decoder=new TextDecoder()
    for(const id of [entry.item.id,...entry.indexes,entry.chunks[0]]){
      const {value,done}=await exported.next()
      expect(done).toBe(false)
      if(!done)expect(decoder.decode(value.subarray(0,100))).toContain(id)
    }
    await exported.return(undefined)
    corrupt.add(entry.indexes[0])
    await expect(downloadChunks(aes,drive,entry).next()).rejects.toThrow('receipt')
    expect((await syncDrive(account,aes)).warning).toContain('receipt')
    corrupt.clear()
    const ids=deletionIds([entry])
    expect(ids).toEqual([...entry.indexes,...entry.chunks,entry.item.id])
    deleted.add(entry.item.id)
    await expect(syncDrive(account,aes,drive,ids)).rejects.toThrow('deletion receipts')
    for(const id of ids)deleted.add(id)
    expect((await syncDrive(account,aes,drive,ids)).records.size).toBe(0)
  })
},30000)

test('folder download shares reads and retains small offline JSON shape',async()=>{
  const aes=await key()
  const a=await prepareFile(aes,account,new File(['first'],'a'),'a','note')
  const b=await prepareFile(aes,account,new File([new Uint8Array(5001)],'b'),'folder/b')
  await withNode([...a,...b],async({reads})=>{
    const drive=await syncDrive(account,aes),entries=[...drive.files.values()]
    reads.length=0
    const sizes=[]
    for await(const {path,blob} of downloadFiles(aes,drive,entries))sizes.push([path,blob.size])
    expect(sizes).toEqual([['a.txt',5],['folder/b',5001]])
    expect(reads.length).toBe(1)
    const text=new TextDecoder()
    let json=''
    for await(const part of encryptedChunks(drive,entries[1]))json+=text.decode(part)
    expect(JSON.parse(json)).toEqual({id:b[1].id,ciphertext:await b[1].read(),chunks:{[b[0].id]:await b[0].read()}})
    expect(await encryptedBackup(drive,entries[1])).toEqual(JSON.parse(json))
  })
})

test('a single large file deletion includes every index, chunk and root once',()=>{
  const entry={item:{id:'root'},indexes:['i','j','k'],chunks:Array.from({length:600},(_,i)=>String(i))} as Entry
  const groups=[...deletionGroups([entry])]
  expect(groups.map(g=>g.length)).toEqual([256,256,92])
  expect(groups.flat()).toEqual([...entry.indexes,...entry.chunks,'root'])
})
