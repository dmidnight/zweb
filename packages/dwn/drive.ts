// The node sees encrypted chunks, optional index pages, and one encrypted root
// per file. Names, paths, note bodies, and account keys stay in the wallet.
import {bytesToHex} from '@noble/hashes/utils'

const utf8 = new TextEncoder()
const text = new TextDecoder('utf-8', {fatal:true})
const metadata = 'ZWD1META'
const payload = 'ZWD1PART'
const indexTag = 'ZWD2INDX'
const inlineBytes = 4096
// Leave room in a flat root for a 4096-byte path and name, even after JSON escaping.
export const chunksPerPage = 128
export const chunkBytes = 500 * 1024
export const maxManifestBytes = 32 * 1024
type Header = {
  kind: 'file' | 'note'
  name: string
  path: string
  size: number
  token: string
}
export type Manifest = Header & {
  version: 1 | 2
  chunks: string[]
  inline: string | null
  indexes?: string[]
}
type Root = (Header & {version:1,chunks:string[],inline:string|null}) | (Header & {version:2,index:string})
type Page = {chunks:string[],next:string|null}
type Bytes = Uint8Array<ArrayBuffer>
type Read = (id:string)=>Promise<string>
export type PlannedRecord = {id:string,bytes:number,read:()=>Promise<string>}

function check(ok: unknown, why='Invalid encrypted file.'): asserts ok {
  if (!ok) throw Error(why)
}

function encode(bytes:Uint8Array) {
  if (typeof bytes.toBase64==='function') return bytes.toBase64({alphabet:'base64url',omitPadding:true})
  let raw = ''
  for (let i=0; i<bytes.length; i+=8192) raw+=String.fromCharCode(...bytes.subarray(i,i+8192))
  return btoa(raw).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(s:string):Bytes {
  if (typeof Uint8Array.fromBase64==='function') return Uint8Array.fromBase64(s,{alphabet:'base64url'})
  const raw=atob(s.replaceAll('-','+').replaceAll('_','/'))
  const bytes=new Uint8Array(raw.length)
  for(let i=0;i<bytes.length;i++)bytes[i]=raw.charCodeAt(i)
  return bytes
}
export const manifestPrefix = encode(utf8.encode(metadata))
export const chunkPrefix = encode(utf8.encode(payload))
export const indexPrefix = encode(utf8.encode(indexTag))
export const storedBytes = (ciphertext:string) => Math.floor(ciphertext.length*3/4)

export function validatePath(path:string) {
  check(typeof path==='string' && path.isWellFormed() && utf8.encode(path).length<=4096
    && !/^[a-zA-Z]:\//.test(path) && !/[\\\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(path)
    && path.split('/').every(p=>p.trim() && p.trim()!=='.' && p.trim()!=='..'),
    'Choose a valid relative file path without control characters or parent directories.')
}
function validateHeader(m:Header) {
  check(m?.kind==='file'||m?.kind==='note')
  validatePath(m.path)
  check(m.path.split('/').at(-1)===m.name && (m.kind!=='note' || m.path===m.name),
    'Choose a plain note title or a matching relative file path.')
  check(Number.isSafeInteger(m.size) && m.size>=0)
  if(m.kind==='note')check(m.size>0 && m.size<=400000,'Write a note before saving it.')
  check(typeof m.token==='string' && m.token.length===43 && encode(decode(m.token))===m.token)
}
function addID(seen:Set<string>,id:string) {
  check(typeof id==='string' && /^sha256:[a-f0-9]{64}$/.test(id) && !seen.has(id))
  seen.add(id)
}
function validate(m:Manifest) {
  validateHeader(m)
  const count=m.size<=inlineBytes ? 0 : Math.ceil(m.size/chunkBytes)
  check(Array.isArray(m.chunks) && m.chunks.length===count)
  const seen=new Set<string>()
  if(count>chunksPerPage){
    check(m.version===2 && Array.isArray(m.indexes) && m.indexes.length===Math.ceil(count/chunksPerPage))
    for(const id of m.indexes)addID(seen,id)
  } else check(m.version===1 && m.indexes===undefined)
  for(const id of m.chunks)addID(seen,id)
  if (count===0) {
    check(typeof m.inline==='string' && m.inline.length===Math.ceil(m.size*4/3))
    const bytes=decode(m.inline)
    try {check(encode(bytes)===m.inline)} finally {bytes.fill(0)}
  } else check(m.inline===null)
}

function aad(key:CryptoKey,account:string,tag:string,context:(string|number)[]) {
  check(key.algorithm.name==='AES-GCM' && (key.algorithm as AesKeyAlgorithm).length===256 && !key.extractable,
    'An unlocked wallet key is required.')
  check(typeof account==='string' && account.length>0,'Missing wallet account.')
  return utf8.encode(JSON.stringify(['zweb.drive.aes256gcm/1',account,tag,...context]))
}

async function digest(bytes:Bytes) {
  return 'sha256:'+bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
}
async function encrypt(key:CryptoKey,tag:string,additionalData:Bytes,iv:Bytes,data:Bytes) {
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,data)
  const raw=new Uint8Array(20+ct.byteLength)
  raw.set(utf8.encode(tag))
  raw.set(iv,8)
  raw.set(new Uint8Array(ct),20)
  return raw
}

const changed='The selected file changed. Choose it again.'
// Generate a fresh IV for each record. The approval covers the resulting
// ciphertext IDs and sizes. Keep only metadata and a way to reread each slice.
// Reusing the IV is safe only for the identical plaintext and additional data.
async function plan(key:CryptoKey,account:string,tag:string,context:(string|number)[],source:()=>Promise<Bytes>):Promise<PlannedRecord> {
  const additionalData=aad(key,account,tag,context)
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const data=await source()
  try {
    const fingerprint=await digest(data)
    const raw=await encrypt(key,tag,additionalData,iv,data)
    const bytes=raw.length,id=await digest(raw)
    check(bytes>=48 && bytes<=(tag===payload ? chunkBytes+36 : maxManifestBytes))
    return {id,bytes,async read(){
      const fresh=await source()
      try {
        // Compare before invoking AES-GCM, including on retries.
        check(await digest(fresh)===fingerprint,changed)
        const sealed=await encrypt(key,tag,additionalData,iv,fresh)
        check(await digest(sealed)===id,changed)
        return encode(sealed)
      } finally {fresh.fill(0)}
    }}
  } finally {data.fill(0)}
}

async function slice(file:File,size:number,start:number) {
  const end=Math.min(size,start+chunkBytes)
  const bytes=new Uint8Array(await file.slice(start,end).arrayBuffer())
  if(bytes.length!==end-start || file.size!==size){
    bytes.fill(0)
    throw Error(changed)
  }
  return bytes
}
async function part(file:File,size:number,start:number) {
  const bytes=await slice(file,size,start)
  // The DWN accepts records of at least 48 bytes. Pad a tiny final chunk.
  if(bytes.length>=12)return bytes
  const padded=new Uint8Array(12)
  padded.set(bytes)
  bytes.fill(0)
  return padded
}
const json=(value:Root|Page)=>utf8.encode(JSON.stringify(value))

export async function prepareFile(key:CryptoKey,account:string,file:File,path=file.webkitRelativePath||file.name,kind:Header['kind']='file',progress?:(bytes:number)=>void):Promise<PlannedRecord[]> {
  const size=file.size,token=encode(crypto.getRandomValues(new Uint8Array(32)))
  const header={kind,name:file.name,path,size,token}
  validateHeader(header)
  if(kind==='note')check((await file.text()).trim(),'Write a note before saving it.')
  if(size<=inlineBytes){
    const root=await plan(key,account,metadata,[],async()=>{
      const bytes=await slice(file,size,0)
      try {return json({version:1,...header,chunks:[],inline:encode(bytes)})} finally {bytes.fill(0)}
    })
    progress?.(size)
    return [root]
  }
  const records:PlannedRecord[]=[],chunks:string[]=[]
  for(let start=0;start<size;start+=chunkBytes){
    const record=await plan(key,account,payload,[token,size,chunks.length],()=>part(file,size,start))
    chunks.push(record.id)
    records.push(record)
    progress?.(Math.min(size-start,chunkBytes))
  }
  if(chunks.length<=chunksPerPage){
    records.push(await plan(key,account,metadata,[],async()=>json({version:1,...header,chunks,inline:null})))
  } else {
    // Plan from the tail so each page commits to its successor. Emit in
    // traversal order and publish the root only after every dependency.
    const pages:PlannedRecord[]=[]
    for(let start=Math.floor((chunks.length-1)/chunksPerPage)*chunksPerPage;start>=0;start-=chunksPerPage){
      const page:Page={chunks:chunks.slice(start,start+chunksPerPage),next:pages.at(-1)?.id??null}
      pages.push(await plan(key,account,indexTag,[token,size,start],async()=>json(page)))
    }
    const index=pages.at(-1)!.id
    for(const page of pages.reverse())records.push(page)
    records.push(await plan(key,account,metadata,[],async()=>json({version:2,...header,index})))
  }
  return records
}

// Convenience for small fixtures. Production uploads consume one planned record at a time.
export async function sealFile(...args:Parameters<typeof prepareFile>):Promise<string[]> {
  const records:string[]=[]
  for(const record of await prepareFile(...args))records.push(await record.read())
  return records
}

async function decrypt(key:CryptoKey,account:string,id:string,ciphertext:string,tag:string,context:(string|number)[]) {
  check(typeof ciphertext==='string' && storedBytes(ciphertext)<=(tag===payload ? chunkBytes+36 : maxManifestBytes))
  const raw=decode(ciphertext)
  check(raw.length>=48 && encode(raw)===ciphertext && await digest(raw)===id,'Stored file does not match its receipt.')
  check(text.decode(raw.subarray(0,8))===tag)
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv:raw.subarray(8,20),additionalData:aad(key,account,tag,context)},key,raw.subarray(20))
    .catch(()=>{throw Error('This file could not be authenticated. Check your wallet and recovery kit.')})
  return new Uint8Array(bytes)
}
async function parse<T>(key:CryptoKey,account:string,id:string,ciphertext:string,tag:string,context:(string|number)[]):Promise<T> {
  const raw=await decrypt(key,account,id,ciphertext,tag,context)
  try {
    const encoded=text.decode(raw)
    const value=JSON.parse(encoded)
    // Reject duplicate JSON keys and noncanonical encodings.
    check(value && typeof value==='object' && JSON.stringify(value)===encoded)
    return value
  } finally {raw.fill(0)}
}

export async function openManifest(key:CryptoKey,account:string,id:string,ciphertext:string,read?:Read):Promise<Manifest> {
  const root=await parse<Root>(key,account,id,ciphertext,metadata,[])
  if(root.version===1){
    check(Object.keys(root).length===8)
    validate(root)
    return root
  }
  validateHeader(root)
  check(root.version===2 && Object.keys(root).length===7 && typeof read==='function')
  const {index,...header}=root
  const count=Math.ceil(header.size/chunkBytes)
  check(count>chunksPerPage)
  const chunks:string[]=[],indexes:string[]=[],seen=new Set([id])
  let next:string|null=index
  // The authenticated file size fixes the exact number and length of pages.
  // Never allocate from a claimed length or follow an unbounded next pointer.
  for(let start=0;start<count;start+=chunksPerPage){
    check(typeof next==='string')
    addID(seen,next)
    indexes.push(next)
    const page:Page=await parse<Page>(key,account,next,await read(next),indexTag,[header.token,header.size,start])
    check(Object.keys(page).length===2 && Array.isArray(page.chunks) && page.chunks.length===Math.min(count-start,chunksPerPage))
    for(const chunk of page.chunks){
      addID(seen,chunk)
      chunks.push(chunk)
    }
    next=page.next
  }
  check(next===null)
  return {...header,chunks,indexes,inline:null}
}

export async function* openFileChunks(key:CryptoKey,account:string,m:Manifest,read:Read):AsyncGenerator<Bytes> {
  validate(m)
  const {inline,chunks,size,token}=m
  if(inline!==null){
    yield decode(inline)
    return
  }
  const count=Math.ceil(size/chunkBytes)
  for(let i=0;i<count;i++){
    const id=chunks[i]
    const raw=await decrypt(key,account,id,await read(id),payload,[token,size,i])
    const n=Math.min(chunkBytes,size-i*chunkBytes)
    if(raw.length!==Math.max(n,12) || raw.subarray(n).some(Boolean)){
      raw.fill(0)
      throw Error('Invalid encrypted file length or padding.')
    }
    yield raw.subarray(0,n)
  }
}

export async function openFile(key:CryptoKey,account:string,m:Manifest,read:Read):Promise<Blob>{
  const parts:Blob[]=[]
  for await(const raw of openFileChunks(key,account,m,read)){
    try {parts.push(new Blob([raw]))} finally {raw.fill(0)}
  }
  const file=new Blob(parts,{type:'application/octet-stream'})
  check(file.size===m.size)
  return file
}
