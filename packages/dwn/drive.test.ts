import {test,expect} from 'bun:test'
import {recordID} from './index.ts'
import {
  chunkBytes,chunkPrefix,chunksPerPage,indexPrefix,manifestPrefix,maxManifestBytes,openFile,openFileChunks,
  openManifest,prepareFile,sealFile,storedBytes,validatePath,type Manifest,
} from './drive.ts'

const account='wallet-one'
const generate=(exportable=false)=>crypto.subtle.generateKey({name:'AES-GCM',length:256},exportable,['encrypt','decrypt'])
const prefix=(s:string)=>Buffer.from(s,'base64url').subarray(0,8).toString('base64url')
const alter=(s:string)=>{
  const bytes=Buffer.from(s,'base64url')
  bytes[bytes.length-1]^=1
  return bytes.toString('base64url')
}

test('private notes and inline files bind to this wallet and device key',async()=>{
  const key=await generate()
  const name='private-'+crypto.randomUUID()
  const body='private text — '+crypto.randomUUID()
  const note=new File([body],name)
  const [s]=await sealFile(key,account,note,name,'note')
  expect(prefix(s)).toBe(manifestPrefix)
  expect(Buffer.from(s,'base64url').includes(name)).toBe(false)
  expect(Buffer.from(s,'base64url').includes(body)).toBe(false)
  expect((await sealFile(key,account,note,name,'note'))[0]).not.toBe(s)
  const id=recordID(s)
  const m=await openManifest(key,account,id,s)
  expect(m).toMatchObject({kind:'note',name,path:name,chunks:[]})
  expect(await (await openFile(key,account,m,async()=>{throw Error('Unexpected chunk')})).text()).toBe(body)
  await expect(openManifest(key,'wallet-two',id,s)).rejects.toThrow()
  await expect(openManifest(await generate(),account,id,s)).rejects.toThrow()
  const changed=alter(s)
  await expect(openManifest(key,account,id,changed)).rejects.toThrow()
  await expect(openManifest(key,account,recordID(changed),changed)).rejects.toThrow()
  await expect(sealFile(await generate(true),account,note)).rejects.toThrow()
  await expect(sealFile(key,account,new File([' '],name),name,'note')).rejects.toThrow()
})

test('nested folders, empty files, inline boundary and tiny trailing chunks round-trip',async()=>{
  const key=await generate()
  for(const n of [0,4096,4097,chunkBytes,chunkBytes+1]) {
    const bytes=new Uint8Array(n)
    if(n)bytes[n-1]=255
    const path='2026/居住/土.bin'
    const parts=await sealFile(key,account,new File([bytes],'土.bin'),path)
    const meta=parts.pop()!
    const m=await openManifest(key,account,recordID(meta),meta)
    expect(m.path).toBe(path)
    expect(m.chunks).toEqual(parts.map(recordID))
    expect(parts.length).toBe(n<=4096?0:Math.ceil(n/chunkBytes))
    for(const part of parts){
      expect(prefix(part)).toBe(chunkPrefix)
      expect(storedBytes(part)).toBe(Buffer.from(part,'base64url').length)
      expect(storedBytes(part)).toBeGreaterThanOrEqual(48)
      expect(storedBytes(part)).toBeLessThanOrEqual(524288)
    }
    const blob=await openFile(key,account,m,async id=>parts[m.chunks.indexOf(id)])
    expect(Buffer.from(await blob.arrayBuffer()).equals(bytes)).toBe(true)
  }
})

test('chunk order, length, ciphertext and per-file binding are authenticated',async()=>{
  const key=await generate()
  const parts=await sealFile(key,account,new File([new Uint8Array(chunkBytes+50)],'archive.dat'))
  const meta=parts.pop()!
  const m=await openManifest(key,account,recordID(meta),meta)
  const read=async(id:string)=>parts[m.chunks.indexOf(id)]
  await expect(openFile(key,'different',m,read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,size:m.size+1},read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,token:'x'.repeat(43)},read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,chunks:m.chunks.toReversed()},read)).rejects.toThrow()
  await expect(openFile(key,account,m,async()=>alter(parts[0]))).rejects.toThrow()
  await expect(openFile(key,account,{...m,chunks:[]},read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,chunks:[m.chunks[0],m.chunks[0]]},read)).rejects.toThrow()
})

test('unsafe path components and unrepresentable file lengths fail before encryption',async()=>{
  for(const path of ['../a','/a','a/../b','x/.','x//y','x/','back\\slash','C:/folder/file','\u202eexe','a\u0000b']) {
    expect(()=>validatePath(path)).toThrow()
  }
  for(const size of [Number.MAX_SAFE_INTEGER+1,NaN,1.1,-1]){
    await expect(prepareFile(await generate(),account,{name:'large',size} as File)).rejects.toThrow()
  }
})

test('plans reread each slice, reject changed content, and retry with exactly the approved ID',async()=>{
  const key=await generate()
  for(const size of [3,4097,chunkBytes+1]){
    let value=1,reads=0
    const file={size,name:'mutable',slice:(start:number,end:number)=>{
      reads++
      return new Blob([new Uint8Array(end-start).fill(value)])
    }} as File
    const plan=await prepareFile(key,account,file)
    expect(reads).toBe(Math.ceil(size/chunkBytes))
    const record=plan[size>chunkBytes?1:0]
    const first=await record.read()
    expect(recordID(first)).toBe(record.id)
    expect(storedBytes(first)).toBe(record.bytes)
    value=2
    await expect(record.read()).rejects.toThrow('changed')
    value=1
    expect(await record.read()).toBe(first)
    expect(reads).toBe(Math.ceil(size/chunkBytes)+3)
  }
})

test('files beyond one batch stream through bounded authenticated index pages',async()=>{
  const key=await generate()
  const size=chunksPerPage*chunkBytes+1
  const name='large.bin',progress:number[]=[]
  const file={name,size,slice:(start:number,end:number)=>{
    expect(end-start).toBeLessThanOrEqual(chunkBytes)
    return new Blob([new Uint8Array(end-start).fill(start/chunkBytes)])
  }} as File
  const plan=await prepareFile(key,account,file,'folder/'+name,'file',n=>progress.push(n))
  expect(size).toBeGreaterThan(31*1024*1024)
  expect(progress.reduce((a,b)=>a+b,0)).toBe(size)
  expect(progress.length).toBe(chunksPerPage+1)
  const root=plan.at(-1)!,indexes=plan.slice(-3,-1),chunks=plan.slice(0,-3)
  expect(chunks.length).toBe(chunksPerPage+1)
  expect(chunks.every(c=>c.bytes<=524288)).toBe(true)
  expect(chunks.at(-1)!.bytes).toBe(48)
  for(const page of indexes){
    expect(page.bytes).toBeLessThanOrEqual(maxManifestBytes)
    expect(prefix(await page.read())).toBe(indexPrefix)
  }
  const encrypted=await root.read()
  expect(prefix(encrypted)).toBe(manifestPrefix)
  expect(root.bytes).toBeLessThanOrEqual(maxManifestBytes)
  const byID=new Map(plan.map(p=>[p.id,p]))
  const read=async(id:string)=>byID.get(id)!.read()
  const m=await openManifest(key,account,root.id,encrypted,read)
  expect(m.version).toBe(2)
  expect(m.indexes).toEqual(indexes.map(p=>p.id))
  expect(m.chunks).toEqual(chunks.map(p=>p.id))
  let length=0,reads=0
  for await(const part of openFileChunks(key,account,m,async id=>{reads++;return read(id)})){
    expect(reads).toBe(length/chunkBytes+1)
    expect(part[0]).toBe((reads-1)%256)
    expect(part.at(-1)).toBe(part[0])
    length+=part.length
  }
  expect(length).toBe(size)
  await expect(openManifest(key,account,root.id,encrypted)).rejects.toThrow()
  await expect(openManifest(key,'another',root.id,encrypted,read)).rejects.toThrow()
  await expect(openManifest(key,account,root.id,encrypted,async()=>indexes[1].read())).rejects.toThrow()
  await expect(openManifest(key,account,root.id,encrypted,async()=>indexes[0].read())).rejects.toThrow()
  await expect(openManifest(key,account,root.id,encrypted,async id=>alter(await read(id)))).rejects.toThrow()
  await expect(openFile(key,account,{...m,indexes:[indexes[0].id,indexes[0].id]},read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,indexes:[chunks[0].id,indexes[1].id]},read)).rejects.toThrow()
  await expect(openFile(key,account,{...m,size:size+1},read)).rejects.toThrow()
},30000)

// Construct authenticated yet semantically invalid records independently of the writer.
async function fixture(key:CryptoKey,tag:string,context:(string|number)[],value:object){
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const additionalData=Buffer.from(JSON.stringify(['zweb.drive.aes256gcm/1',account,tag,...context]))
  const data=Buffer.from(JSON.stringify(value))
  const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,data)
  const ciphertext=Buffer.concat([Buffer.from(tag),iv,Buffer.from(sealed)]).toString('base64url')
  return {id:recordID(ciphertext),ciphertext}
}

test('flat v1 roots written before streaming still open and reject ambiguous metadata',async()=>{
  const key=await generate()
  const body:Manifest={version:1,kind:'file',name:'empty',path:'empty',size:0,token:'A'.repeat(43),chunks:[],inline:''}
  const {id,ciphertext}=await fixture(key,'ZWD1META',[],body)
  expect(await openManifest(key,account,id,ciphertext)).toEqual(body)
  const conflict=await fixture(key,'ZWD1META',[],{...body,index:id})
  await expect(openManifest(key,account,conflict.id,conflict.ciphertext)).rejects.toThrow()
})

test('authenticated malformed page chains stop at the declared length and never cross file boundaries',async()=>{
  const key=await generate()
  const size=chunkBytes*chunksPerPage+1,token='A'.repeat(43)
  const ids=Array.from({length:chunksPerPage+1},(_,i)=>'sha256:'+i.toString(16).padStart(64,'0'))
  const head=ids.slice(0,chunksPerPage),last=ids.at(-1)!
  const tail=[last]
  for(const [first,second,next,offset,owner] of [
    [head.slice(1),tail,null,chunksPerPage,token], // short first page
    [head,[head[0]],null,chunksPerPage,token], // repeated data ID
    [head,tail,head[0],chunksPerPage,token], // attempt to continue past EOF
    [head,tail,null,0,token], // page at the wrong position
    [head,tail,null,chunksPerPage,'B'.repeat(43)], // another file's page
  ] as const){
    const page2=await fixture(key,'ZWD2INDX',[owner,size,offset],{chunks:second,next})
    const page1=await fixture(key,'ZWD2INDX',[token,size,0],{chunks:first,next:page2.id})
    const root=await fixture(key,'ZWD1META',[],{version:2,kind:'file',name:'f',path:'f',size,token,index:page1.id})
    let reads=0
    await expect(openManifest(key,account,root.id,root.ciphertext,async id=>{
      reads++
      return id===page1.id?page1.ciphertext:page2.ciphertext
    })).rejects.toThrow()
    expect(reads).toBeLessThanOrEqual(2)
  }
})
