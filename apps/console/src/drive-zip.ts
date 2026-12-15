import {validatePath} from '../../../packages/dwn/drive.ts'

// ZIP STORE entries. Streamed data carries a trailing CRC and sizes so that
// encrypted chunks only have to be fetched and authenticated once.
type Bytes = Uint8Array<ArrayBuffer>
export type ZipSource = {path:string,blob:Blob} | {path:string,size:number,chunks:AsyncIterable<Bytes>}
const utf8=new TextEncoder()
const table=Uint32Array.from({length:256},(_,n)=>{
  for(let i=0;i<8;i++)n=n&1?(n>>>1)^0xedb88320:n>>>1
  return n
})
function update(crc:number,bytes:Bytes) {
  for(let i=0;i<bytes.length;i++)crc=(crc>>>8)^table[(crc^bytes[i])&255]
  return crc
}
async function* readBlob(blob:Blob) {
  for(let start=0;start<blob.size;start+=1024*1024)
    yield new Uint8Array(await blob.slice(start,start+1024*1024).arrayBuffer())
}
async function checksum(blob:Blob) {
  let crc=0xffffffff
  for await(const bytes of readBlob(blob)) {
    crc=update(crc,bytes)
    bytes.fill(0)
  }
  return (crc^0xffffffff)>>>0
}

export function downloadName(name:string) {
  const safe=name.replace(/[<>:"|?*]/g,'_').replace(/[. ]+$/,'_')
  return /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(safe)?'_'+safe:safe
}
function archiveNames() {
  const files=new Set<string>(),directories=new Set<string>()
  const next=new Map<string,number>()
  return (path:string)=>{
    validatePath(path)
    const segments=path.split('/')
    let parent=''
    for(const [index,segment] of segments.entries()) {
      const isDir=index<segments.length-1
      const name=downloadName(segment)
      const dot=name.lastIndexOf('.')
      const split=dot>0&&!isDir?dot:name.length
      const base=(parent+name).normalize().toLowerCase()
      for(let n=isDir?1:next.get(base)??1;;n++) {
        const candidate=parent+(n===1?name:name.slice(0,split)+' ('+n+')'+name.slice(split))
        const key=candidate.normalize().toLowerCase()
        if(files.has(key)||(!isDir&&directories.has(key)))continue
        if(!isDir){files.add(key);next.set(base,n+1);return utf8.encode(candidate)}
        directories.add(key);parent=candidate+'/';break
      }
    }
    throw Error('Empty archive path.')
  }
}

// PKWARE APPNOTE 4.3.9 and 4.5.3. The all-ones values are reserved, so
// switch to ZIP64 at the boundary itself. A central entry stores only the
// fields whose corresponding fixed-width fields contain sentinels.
const max32=0xffffffff
const max16=0xffff
function header(size:number,magic:number) {
  const h=new DataView(new ArrayBuffer(size))
  h.setUint32(0,magic,true)
  return h
}
function extra(h:DataView,at:number,values:bigint[]) {
  if(!values.length)return
  h.setUint16(at,1,true)
  h.setUint16(at+2,values.length*8,true)
  values.forEach((v,i)=>h.setBigUint64(at+4+8*i,v,true))
}
export function zipHeaders(name:Bytes,size:number,offset:bigint,crc?:number) {
  if(!Number.isSafeInteger(size)||size<0||name.length>max16)throw Error('Invalid ZIP entry.')
  const streamed=crc===undefined
  const far=offset>=BigInt(max32)
  const wide=size>=max32||(streamed&&far)
  const version=wide||far?45:20
  const sizes=wide?[BigInt(size),BigInt(size)]:[]
  const location=far?[...sizes,offset]:sizes
  const localExtra=wide?20:0,centralExtra=location.length?4+8*location.length:0
  const local=header(30+name.length+localExtra,0x04034b50)
  local.setUint16(4,version,true)
  local.setUint16(6,streamed?0x0808:0x0800,true) // UTF-8 and optional data descriptor
  local.setUint16(12,0x21,true) // 1980-01-01, never the source timestamp
  local.setUint32(14,crc??0,true)
  local.setUint32(18,wide?max32:streamed?0:size,true)
  local.setUint32(22,wide?max32:streamed?0:size,true)
  local.setUint16(26,name.length,true)
  local.setUint16(28,localExtra,true)
  new Uint8Array(local.buffer).set(name,30)
  extra(local,30+name.length,sizes)

  const central=header(46+name.length+centralExtra,0x02014b50)
  central.setUint16(4,version,true)
  new Uint8Array(central.buffer).set(new Uint8Array(local.buffer,4,24),6)
  central.setUint32(20,wide?max32:size,true)
  central.setUint32(24,wide?max32:size,true)
  central.setUint16(30,centralExtra,true)
  central.setUint32(42,far?max32:Number(offset),true)
  new Uint8Array(central.buffer).set(name,46)
  extra(central,46+name.length,location)
  const descriptor=streamed?header(wide?24:16,0x08074b50):undefined
  if(descriptor) {
    if(wide){
      descriptor.setBigUint64(8,BigInt(size),true)
      descriptor.setBigUint64(16,BigInt(size),true)
    }else{
      descriptor.setUint32(8,size,true)
      descriptor.setUint32(12,size,true)
    }
  }
  return {local,central,descriptor}
}

export function zipTrailer(count:number,bytes:bigint,offset:bigint) {
  const wide=count>=max16||bytes>=BigInt(max32)||offset>=BigInt(max32)
  const end=wide?76:0
  if(offset+bytes+BigInt(end+22)>0xffffffffffffffffn)throw Error('ZIP64 archive too large.')
  const view=new DataView(new ArrayBuffer(end+22))
  if(wide) {
    view.setUint32(0,0x06064b50,true) // ZIP64 end of central directory
    view.setBigUint64(4,44n,true)
    view.setUint16(12,45,true)
    view.setUint16(14,45,true)
    view.setBigUint64(24,BigInt(count),true)
    view.setBigUint64(32,BigInt(count),true)
    view.setBigUint64(40,bytes,true)
    view.setBigUint64(48,offset,true)
    view.setUint32(56,0x07064b50,true) // ZIP64 locator
    view.setBigUint64(64,offset+bytes,true)
    view.setUint32(72,1,true)
  }
  view.setUint32(end,0x06054b50,true)
  view.setUint16(end+8,Math.min(max16,count),true)
  view.setUint16(end+10,Math.min(max16,count),true)
  view.setUint32(end+12,bytes>=BigInt(max32)?max32:Number(bytes),true)
  view.setUint32(end+16,offset>=BigInt(max32)?max32:Number(offset),true)
  return new Uint8Array(view.buffer)
}

async function* parts(files:AsyncIterable<ZipSource>) {
  const directory:Bytes[]=[]
  const nameFor=archiveNames()
  let offset=0n,dirSize=0n
  for await(const file of files) {
    const name=nameFor(file.path)
    const size='blob' in file?file.blob.size:file.size
    const {local,central,descriptor}=zipHeaders(name,size,offset,'blob' in file?await checksum(file.blob):undefined)
    yield new Uint8Array(local.buffer)
    if('blob' in file)yield file.blob
    else if(descriptor) {
      let crc=0xffffffff,remaining=size
      for await(const bytes of file.chunks) {
        remaining-=bytes.byteLength
        if(remaining<0)throw Error('Longer than expected ZIP entry.')
        crc=update(crc,bytes)
        yield bytes
      }
      if(remaining!==0)throw Error('Incomplete ZIP entry.')
      central.setUint32(16,crc^0xffffffff,true)
      descriptor.setUint32(4,crc^0xffffffff,true)
      yield new Uint8Array(descriptor.buffer)
    }
    directory.push(new Uint8Array(central.buffer))
    offset+=BigInt(size)+BigInt(local.byteLength+(descriptor?.byteLength??0))
    dirSize+=BigInt(central.byteLength)
  }
  yield* directory
  yield zipTrailer(directory.length,dirSize,offset)
}

// Await each write before advancing the generator. The provider of a chunk
// may wipe it as soon as the next chunk is requested.
export async function* zipChunks(files:AsyncIterable<ZipSource>):AsyncGenerator<Bytes> {
  for await(const part of parts(files)) {
    if(part instanceof Blob)yield* readBlob(part)
    else yield part
  }
}

// Browsers without streaming download support can still export a single Blob.
// Snapshot each mutable chunk before requesting its successor.
export async function zip(files:AsyncIterable<ZipSource>) {
  const body:Blob[]=[]
  for await(const part of parts(files))body.push(part instanceof Blob?part:new Blob([part]))
  return new Blob(body,{type:'application/zip'})
}
