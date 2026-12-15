import {test,expect} from 'bun:test'
import {droppedFiles,encryptedGroups,zip} from './drive-files'
import {openManifest} from '../../../packages/dwn/drive.ts'
import {recordID} from '../../../packages/dwn/index.ts'

test('dropped directories keep their root, nested names and all reader pages',async()=>{
  const leaf=(name:string)=>({name,isFile:true,file:(next:(file:File)=>void)=>next(new File(['data'],name))})
  function directory(name:string,children:unknown[]) {
    let page=0
    return {name,isDirectory:true,createReader:()=>({
      readEntries:(next:(items:unknown[])=>void)=>next(page<children.length?[children[page++]]:[])
    })}
  }
  const root=directory('papers',[leaf('one.pdf'),directory('notes',[leaf('two.txt')]),leaf('three.md')])
  const transfer={items:[{kind:'file',webkitGetAsEntry:()=>root}]} as unknown as DataTransfer
  const files=await droppedFiles(transfer)
  expect(files.map(f=>f.path)).toEqual(['papers/one.pdf','papers/notes/two.txt','papers/three.md'])
  expect(files.map(f=>f.file.name)).toEqual(['one.pdf','two.txt','three.md'])
})

test('each encrypted group keeps all chunks of each file together',async()=>{
  const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
  const files=Array.from({length:255},(_,i)=>({file:new File([],i+'.txt'),path:i+'.txt'}))
  files.push({file:new File([new Uint8Array(4097)],'large'),path:'large'})
  const groups=encryptedGroups(key,'owner',files)
  const observed=[]
  for await(const {count,write} of groups) {
    observed.push([count,write.length])
    const meta=write.at(-1)!
    const file=await openManifest(key,'owner',recordID(meta),meta)
    if(file.name==='large')expect(file.chunks).toEqual([recordID(write[0])])
  }
  expect(observed).toEqual([[255,255],[1,2]])
})

test('ZIP export preserves relative paths and avoids duplicate archive names',async()=>{
  async function* files(){
    for(const path of ['a/one.txt','a/one.txt','A/ONE.txt','b/two','a'])yield {path,blob:new Blob(['123456789'])}
  }
  const blob=await zip(files())
  const bytes=Buffer.from(await blob.arrayBuffer())
  const end=bytes.length-22
  expect(bytes.readUInt32LE(end)).toBe(0x06054b50)
  expect(bytes.readUInt16LE(end+10)).toBe(5)
  let at=bytes.readUInt32LE(end+16)
  const names=[]
  while(at<end){
    expect(bytes.readUInt32LE(at)).toBe(0x02014b50)
    expect(bytes.readUInt32LE(at+16)).toBe(0xcbf43926)
    const n=bytes.readUInt16LE(at+28)
    const local=bytes.readUInt32LE(at+42)
    expect(bytes.readUInt32LE(local)).toBe(0x04034b50)
    const name=bytes.subarray(at+46,at+46+n).toString()
    expect(bytes.subarray(local+30,local+30+n).toString()).toBe(name)
    names.push(name)
    at+=46+n
  }
  expect(names).toEqual(['a/one.txt','a/one (2).txt','A/ONE (3).txt','b/two','a (2)'])
  async function* invalid(){yield {path:'../file',blob:new Blob()}}
  await expect(zip(invalid())).rejects.toThrow()
})
