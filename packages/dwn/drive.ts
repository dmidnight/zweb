// The node sees one encrypted manifest per file plus encrypted chunks. No name,
// relative path, note body, or account key crosses the network in plaintext.
import {recordID} from './index.ts'

const utf8 = new TextEncoder()
const text = new TextDecoder('utf-8', {fatal:true})
const metadata = 'ZWD1META'
const payload = 'ZWD1PART'
const inlineBytes = 4096
export const chunkBytes = 500 * 1024
export const maxManifestBytes = 32 * 1024
// Keep a file and all of its chunks in one atomic write (32 MiB encrypted limit).
export const maxFileBytes = 31 * 1024 * 1024
export type Manifest = {
  version: 1
  kind: 'file' | 'note'
  name: string
  path: string
  size: number
  token: string
  chunks: string[]
  inline: string | null
}
function check(ok: unknown, why='Invalid encrypted file.'): asserts ok {
  if (!ok) throw Error(why)
}

function encode(bytes:Uint8Array) {
  let raw = ''
  for (let i=0; i<bytes.length; i+=8192) raw+=String.fromCharCode(...bytes.subarray(i,i+8192))
  return btoa(raw).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(s:string) {
  const raw=atob(s.replaceAll('-','+').replaceAll('_','/'))
  const bytes=new Uint8Array(raw.length)
  for(let i=0;i<bytes.length;i++)bytes[i]=raw.charCodeAt(i)
  return bytes
}
export const manifestPrefix = encode(utf8.encode(metadata))
export const chunkPrefix = encode(utf8.encode(payload))
export const storedBytes = (ciphertext:string) => Math.floor(ciphertext.length*3/4)

export function validatePath(path:string) {
  check(typeof path==='string' && path.isWellFormed() && utf8.encode(path).length<=4096
    && !/^[a-zA-Z]:\//.test(path) && !/[\\\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(path)
    && path.split('/').every(p=>p.trim() && p.trim()!=='.' && p.trim()!=='..'),
    'Choose a valid relative file path without control characters or parent directories.')
}
function validate(m:Manifest) {
  check(m?.version===1 && (m.kind==='file'||m.kind==='note'))
  validatePath(m.path)
  check(m.path.split('/').at(-1)===m.name && (m.kind!=='note' || m.path===m.name))
  check(Number.isSafeInteger(m.size) && m.size>=0 && m.size<=maxFileBytes)
  check(typeof m.token==='string' && /^[A-Za-z0-9_-]{43}$/.test(m.token))
  check(Array.isArray(m.chunks) && m.chunks.length===(m.size<=inlineBytes?0:Math.ceil(m.size/chunkBytes))
    && new Set(m.chunks).size===m.chunks.length && m.chunks.every(id=>typeof id==='string' && /^sha256:[a-f0-9]{64}$/.test(id)))
  if (m.chunks.length===0) {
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

async function encrypt(key:CryptoKey,account:string,tag:string,context:(string|number)[],data:Uint8Array<ArrayBuffer>) {
  const iv=crypto.getRandomValues(new Uint8Array(12))
  try {
    const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(key,account,tag,context)},key,data)
    const raw=new Uint8Array(20+ct.byteLength)
    raw.set(utf8.encode(tag))
    raw.set(iv,8)
    raw.set(new Uint8Array(ct),20)
    return encode(raw)
  } finally {data.fill(0)}
}

async function decrypt(key:CryptoKey,account:string,id:string,ciphertext:string,tag:string,context:(string|number)[]) {
  check(recordID(ciphertext)===id,'Stored file does not match its receipt.')
  const raw=decode(ciphertext)
  check(raw.length>=48 && text.decode(raw.subarray(0,8))===tag)
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv:raw.subarray(8,20),additionalData:aad(key,account,tag,context)},key,raw.subarray(20))
    .catch(()=>{throw Error('This file could not be authenticated. Check your wallet and recovery kit.')})
  return new Uint8Array(bytes)
}

export async function sealFile(key:CryptoKey,account:string,file:File,path=file.webkitRelativePath||file.name,kind:Manifest['kind']='file'):Promise<string[]> {
  validatePath(path)
  check(file.size<=maxFileBytes,'Each file must fit in a single transfer, up to 31 MiB.')
  check(path.split('/').at(-1)===file.name && (kind!=='note'||file.name===path),'Choose a plain note title or a matching relative file path.')
  if(kind==='note')check(file.size>0 && file.size<=400000 && (await file.text()).trim(),'Write a note before saving it.')
  const m:Manifest={version:1,kind,name:file.name,path,size:file.size,token:encode(crypto.getRandomValues(new Uint8Array(32))),chunks:[],inline:null}
  const records:string[]=[]
  if(file.size<=inlineBytes) {
    const bytes=new Uint8Array(await file.arrayBuffer())
    try {m.inline=encode(bytes)} finally {bytes.fill(0)}
  } else {
    for(let start=0;start<file.size;start+=chunkBytes){
      const bytes=new Uint8Array(await file.slice(start,start+chunkBytes).arrayBuffer())
      check(bytes.length===Math.min(file.size-start,chunkBytes),'The selected file changed. Choose it again.')
      // The DWN accepts records of at least 48 bytes. Pad a tiny final chunk.
      const part=bytes.length<12?new Uint8Array(12):bytes
      if(part!==bytes){part.set(bytes);bytes.fill(0)}
      const ciphertext=await encrypt(key,account,payload,[m.token,m.size,m.chunks.length],part)
      records.push(ciphertext)
      m.chunks.push(recordID(ciphertext))
    }
  }
  validate(m)
  records.push(await encrypt(key,account,metadata,[],utf8.encode(JSON.stringify(m))))
  return records
}

export async function openManifest(key:CryptoKey,account:string,id:string,ciphertext:string):Promise<Manifest> {
  check(storedBytes(ciphertext)<=maxManifestBytes)
  const raw=await decrypt(key,account,id,ciphertext,metadata,[])
  try {
    const m:Manifest=JSON.parse(text.decode(raw))
    validate(m)
    return m
  } finally {raw.fill(0)}
}

export async function openFile(key:CryptoKey,account:string,m:Manifest,read:(id:string)=>Promise<string>):Promise<Blob>{
  validate(m)
  const parts:Blob[]=[]
  if(m.inline!==null){
    const raw=decode(m.inline)
    try {parts.push(new Blob([raw]))} finally {raw.fill(0)}
  }
  for(let i=0;i<m.chunks.length;i++){
    const id=m.chunks[i]
    const raw=await decrypt(key,account,id,await read(id),payload,[m.token,m.size,i])
    try {
      const n=Math.min(chunkBytes,m.size-i*chunkBytes)
      check(raw.length===Math.max(n,12))
      parts.push(new Blob([raw.subarray(0,n)]))
    } finally {raw.fill(0)}
  }
  const file=new Blob(parts,{type:'application/octet-stream'})
  check(file.size===m.size)
  return file
}
