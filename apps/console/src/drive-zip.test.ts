import {expect,test} from 'bun:test'
import {zip,zipChunks,zipHeaders,zipTrailer,type ZipSource} from './drive-zip'

const name=new TextEncoder().encode('x')
const sentinel=0xffffffff

test('ZIP64 sizes and offsets use 64-bit fields exactly at each reserved value',()=>{
  const small=zipHeaders(name,sentinel-1,BigInt(sentinel-1),7)
  expect(small.local.byteLength).toBe(31)
  expect(small.central.byteLength).toBe(47)
  expect(small.central.getUint32(20,true)).toBe(sentinel-1)
  expect(small.central.getUint32(42,true)).toBe(sentinel-1)
  const big=zipHeaders(name,sentinel,0n)
  expect(big.local.getUint16(4,true)).toBe(45)
  expect(big.local.getUint32(18,true)).toBe(sentinel)
  expect(big.local.getUint16(31,true)).toBe(1)
  expect(big.local.getUint16(33,true)).toBe(16)
  expect(big.local.getBigUint64(35,true)).toBe(BigInt(sentinel))
  expect(big.local.getBigUint64(43,true)).toBe(BigInt(sentinel))
  expect(big.descriptor?.byteLength).toBe(24)
  expect(big.descriptor?.getBigUint64(16,true)).toBe(BigInt(sentinel))
  const far=zipHeaders(name,5,BigInt(sentinel),0)
  expect(far.local.byteLength).toBe(31)
  expect(far.central.getUint32(20,true)).toBe(5)
  expect(far.central.getUint32(42,true)).toBe(sentinel)
  expect(far.central.getUint16(49,true)).toBe(8)
  expect(far.central.getBigUint64(51,true)).toBe(BigInt(sentinel))
  const both=zipHeaders(name,2**32+99,2n**53n+3n)
  expect(both.central.getUint16(30,true)).toBe(28)
  expect(both.central.getBigUint64(51,true)).toBe(2n**32n+99n)
  expect(both.central.getBigUint64(59,true)).toBe(2n**32n+99n)
  expect(both.central.getBigUint64(67,true)).toBe(2n**53n+3n)
})

test('ZIP64 trailer carries exact counts, directory bytes and offset when classic fields saturate',()=>{
  expect(zipTrailer(65534,12n,6n).length).toBe(22)
  for(const [count,bytes,offset] of [
    [65535,40n,88n],[65536,4096n,95n],[1,0xffffffffn,85n],[2,96n,0xffffffffn],
    [72000,2n**32n+10n,2n**53n+1n]
  ] as const){
    const view=new DataView(zipTrailer(count,bytes,offset).buffer)
    expect(view.byteLength).toBe(98)
    expect(view.getUint32(0,true)).toBe(0x06064b50)
    expect(view.getBigUint64(4,true)).toBe(44n)
    expect(view.getBigUint64(24,true)).toBe(BigInt(count))
    expect(view.getBigUint64(32,true)).toBe(BigInt(count))
    expect(view.getBigUint64(40,true)).toBe(bytes)
    expect(view.getBigUint64(48,true)).toBe(offset)
    expect(view.getUint32(56,true)).toBe(0x07064b50)
    expect(view.getBigUint64(64,true)).toBe(offset+bytes)
    expect(view.getUint32(76,true)).toBe(0x06054b50)
    expect(view.getUint16(86,true)).toBe(Math.min(65535,count))
    expect(view.getUint32(88,true)).toBe(Math.min(sentinel,Number(bytes)))
    expect(view.getUint32(92,true)).toBe(Math.min(sentinel,Number(offset)))
  }
  expect(()=>zipTrailer(1,4n,2n**64n-1n)).toThrow()
})

test('streamed ZIP retains original data while input chunks are wiped and carries a checked CRC',async()=>{
  const values=['1234','56','789']
  async function* chunks(){
    for(const value of values) {
      const bytes=new TextEncoder().encode(value)
      yield bytes
      bytes.fill(0)
    }
  }
  async function* files():AsyncGenerator<ZipSource>{
    yield {path:'x',size:9,chunks:chunks()}
    yield {path:'X',blob:new Blob([])}
  }
  const bytes=Buffer.from(await (await zip(files())).arrayBuffer())
  expect(bytes.readUInt16LE(6)).toBe(0x0808)
  expect(bytes.subarray(31,40).toString()).toBe('123456789')
  expect(bytes.readUInt32LE(40)).toBe(0x08074b50)
  expect(bytes.readUInt32LE(44)).toBe(0xcbf43926)
  expect(bytes.readUInt32LE(48)).toBe(9)
  expect(bytes.readUInt32LE(52)).toBe(9)
  expect(bytes.readUInt32LE(56)).toBe(0x04034b50)
  expect(bytes.subarray(86,91).toString()).toBe('X (2)')
  const directory=bytes.readUInt32LE(bytes.length-6)
  expect(bytes.readUInt32LE(directory+16)).toBe(0xcbf43926)
  expect(bytes.readUInt32LE(directory+47+42)).toBe(56)
  const output:Buffer[]=[]
  for await(const chunk of zipChunks(files()))output.push(Buffer.from(chunk))
  expect(Buffer.concat(output)).toEqual(bytes)
})

test('ZIP streaming is demand-driven and stops at invalid paths, size mismatch, or cancellation',async()=>{
  let reads=0,closed=0
  async function* chunks(){
    try{
      reads++
      yield new Uint8Array(2)
      reads++
      yield new Uint8Array(4)
    }finally{closed++}
  }
  async function* files(size:number,path='a'){yield {path,size,chunks:chunks()}}
  await expect(zip(files(6,'../a'))).rejects.toThrow()
  await expect(zip(files(-1))).rejects.toThrow()
  const next=zipChunks(files(6))
  await next.next()
  expect(reads).toBe(0)
  await next.next()
  await next.return(undefined)
  expect(reads).toBe(1)
  expect(closed).toBe(1)
  await expect(zip(files(5))).rejects.toThrow()
  await expect(zip(files(7))).rejects.toThrow()
})
