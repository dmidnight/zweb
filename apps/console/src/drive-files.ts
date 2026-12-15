import {maxFileBytes,sealFile,storedBytes,validatePath,type Manifest} from '../../../packages/dwn/drive.ts'

export type Source = {file:File,path:string,kind?:Manifest['kind']}
export function pickedFiles(files:FileList) {
  return Array.from(files,file=>({file,path:file.webkitRelativePath||file.name}))
}

async function walk(entry:FileSystemEntry,parent:string,out:Source[]) {
  const path=parent+entry.name
  validatePath(path)
  if(entry.isFile) {
    const file=await new Promise<File>((ok,fail)=>(entry as FileSystemFileEntry).file(ok,fail))
    out.push({file,path})
  } else if(entry.isDirectory) {
    const reader=(entry as FileSystemDirectoryEntry).createReader()
    // A directory can require several readEntries calls, even on a local disk.
    for(;;) {
      const children=await new Promise<FileSystemEntry[]>((ok,fail)=>reader.readEntries(ok,fail))
      if(!children.length)break
      for(const child of children)await walk(child,path+'/',out)
    }
  } else throw Error('Choose regular files or folders.')
}

export async function droppedFiles(transfer:DataTransfer) {
  // The browser only permits access to dataTransfer during the drop event.
  const entries=Array.from(transfer.items).filter(i=>i.kind==='file').map(i=>i.webkitGetAsEntry?.())
  if(!entries.some(Boolean))return pickedFiles(transfer.files)
  const files:Source[]=[]
  for(const entry of entries) {
    if(!entry)throw Error('Could not read the entire selection. Choose the files with Add files or Add folder.')
    await walk(entry,'',files)
  }
  return files
}

// A batch is atomic on the node. Never split a file from its manifest. Limit
// memory to the current batch plus one file, even for large folder uploads.
export const maxRecords=256
export const maxGroupBytes=32*1024*1024
export async function* encryptedGroups(key:CryptoKey,account:string,files:Source[]) {
  if(!files.length)throw Error('Choose a folder containing files or drop one or more files.')
  for(const {file,path} of files) {
    validatePath(path)
    if(file.size>maxFileBytes)throw Error(file.name+' exceeds the 31 MiB per-file limit.')
  }
  let write:string[]=[],bytes=0,count=0
  for(const {file,path,kind} of files) {
    const records=await sealFile(key,account,file,path,kind)
    const n=records.reduce((sum,s)=>sum+storedBytes(s),0)
    if(write.length+records.length>maxRecords || bytes+n>maxGroupBytes) {
      yield {write,count}
      write=[];bytes=0;count=0
    }
    write.push(...records);bytes+=n;count++
  }
  yield {write,count}
}

// Plaintext downloads use a ZIP32 archive with STORE entries. No compression,
// external service, temporary plaintext file or per-file download prompt.
const table=Uint32Array.from({length:256},(_,n)=>{
  for(let i=0;i<8;i++)n=n&1?(n>>>1)^0xedb88320:n>>>1
  return n
})
async function crc32(blob:Blob) {
  let crc=0xffffffff
  for(let start=0;start<blob.size;start+=1024*1024) {
    const bytes=new Uint8Array(await blob.slice(start,start+1024*1024).arrayBuffer())
    for(const b of bytes)crc=(crc>>>8)^table[(crc^b)&255]
    bytes.fill(0)
  }
  return (crc^0xffffffff)>>>0
}
export function downloadName(name:string) {
  const safe=name.replace(/[<>:"|?*]/g,'_').replace(/[. ]+$/,'_')
  return /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(safe)?'_'+safe:safe
}
function archivePath(path:string,used:Set<string>,directories:Set<string>) {
  validatePath(path)
  const segments=path.split('/')
  let parent=''
  for(const [index,segment] of segments.entries()) {
    const isDir=index<segments.length-1
    const name=downloadName(segment)
    const dot=name.lastIndexOf('.')
    const split=dot>0&&!isDir?dot:name.length
    for(let n=1;;n++) {
      const candidate=parent+(n===1?name:name.slice(0,split)+' ('+n+')'+name.slice(split))
      const key=candidate.normalize().toLowerCase()
      if(used.has(key)||(!isDir&&directories.has(key)))continue
      if(!isDir){used.add(key);return candidate}
      directories.add(key);parent=candidate+'/';break
    }
  }
  throw Error('Empty archive path.')
}

export async function zip(files:AsyncIterable<{path:string,blob:Blob}>) {
  const body:BlobPart[]=[],directory:BlobPart[]=[]
  const used=new Set<string>(),directories=new Set<string>()
  let offset=0,dirSize=0
  for await(const {path,blob} of files) {
    const name=new TextEncoder().encode(archivePath(path,used,directories))
    if(name.length>65535 || used.size>65535 || offset+blob.size+dirSize+2*name.length+98>0xffffffff)
      throw Error('This selection is too large for a ZIP download. Choose fewer files.')
    const local=new DataView(new ArrayBuffer(30)),central=new DataView(new ArrayBuffer(46))
    local.setUint32(0,0x04034b50,true)
    local.setUint16(4,20,true)
    local.setUint16(6,0x0800,true) // UTF-8 names
    local.setUint16(12,0x21,true) // DOS date, 1980-01-01
    local.setUint32(14,await crc32(blob),true)
    local.setUint32(18,blob.size,true)
    local.setUint32(22,blob.size,true)
    local.setUint16(26,name.length,true)
    central.setUint32(0,0x02014b50,true)
    central.setUint16(4,20,true)
    new Uint8Array(central.buffer).set(new Uint8Array(local.buffer,4),6)
    central.setUint32(42,offset,true)
    body.push(local,name,blob)
    directory.push(central,name)
    offset+=30+name.length+blob.size
    dirSize+=46+name.length
  }
  const end=new DataView(new ArrayBuffer(22))
  end.setUint32(0,0x06054b50,true)
  end.setUint16(8,used.size,true);end.setUint16(10,used.size,true)
  end.setUint32(12,dirSize,true);end.setUint32(16,offset,true)
  return new Blob([...body,...directory,end],{type:'application/zip'})
}
