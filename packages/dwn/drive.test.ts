import {test,expect} from 'bun:test'
import {recordID} from './index.ts'
import {chunkBytes,chunkPrefix,manifestPrefix,maxFileBytes,openFile,openManifest,sealFile,storedBytes,validatePath} from './drive.ts'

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

test('unsafe path components and over-limit files fail before encryption',async()=>{
  for(const path of ['../a','/a','a/../b','x/.','x//y','x/','back\\slash','C:/folder/file','\u202eexe','a\u0000b']) {
    expect(()=>validatePath(path)).toThrow()
  }
  await expect(sealFile(await generate(),account,new File([new Uint8Array(maxFileBytes+1)],'large'))).rejects.toThrow('31 MiB')
})
