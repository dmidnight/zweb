// Browser/Bun current signing key transport. Recovery shares are independent.
// Callers own the seed buffers and must clear them after use.
import {sign} from '../pq/index.ts'
import {type Bundle, verify, publicKey} from './index.ts'

const suite = {
  profile:'zweb.solo.keyfile/1',
  algorithm:'AES-256-GCM'
} as const

export type KeyFile = typeof suite & {
  did:string
  head:string
  iv:string
  ciphertext:string
}

const encoder=new TextEncoder()
function check(ok:unknown,message:string):asserts ok {
  if(!ok)throw Error(message)
}
function encode(bytes:Uint8Array){
  return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(value:unknown,size:number){
  const message='Invalid key file encoding.'
  check(typeof value==='string' && value.length===Math.ceil(size*4/3) && /^[A-Za-z0-9_-]+$/.test(value),message)
  const bytes=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0))
  check(bytes.length===size && encode(bytes)===value,message)
  return bytes
}
function current(seed:Uint8Array,keys:string[]){
  check(seed instanceof Uint8Array && seed.length===32 && publicKey(seed)===keys.at(-1),
    'The signing key does not match the current identity.')
}
function aad(did:string,head:string){
  return encoder.encode(JSON.stringify([suite.profile,did,head]))
}
function wrappingKey(key:CryptoKey,usage:'encrypt'|'decrypt'){
  check(key instanceof CryptoKey && key.type==='secret' && !key.extractable && key.algorithm.name==='AES-GCM' &&
    (key.algorithm as AesKeyAlgorithm).length===256 && key.usages.includes(usage), 'Expected a wallet encryption key.')
}

export async function lock(bundle:Bundle,seed:Uint8Array,key:CryptoKey):Promise<KeyFile>{
  const {did,head,keys}=verify(bundle)
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const copy=new Uint8Array(seed)
  try{
    current(copy,keys)
    wrappingKey(key,'encrypt')
    const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(did,head),tagLength:128},key,copy)
    return {...suite,did,head,iv:encode(iv),ciphertext:encode(new Uint8Array(ciphertext))}
  }finally{copy.fill(0)}
}

export async function unlock(bundle:Bundle,file:unknown,key:CryptoKey):Promise<Uint8Array>{
  const {did,head,keys}=verify(bundle)
  const expected={...suite,did,head}
  const fields=[...Object.keys(expected),'iv','ciphertext']
  check(file!==null && typeof file==='object' && !Array.isArray(file) &&
    Object.keys(file).length===fields.length && fields.every(k=>Object.hasOwn(file,k)),
    'Invalid key file.')
  const record=file as Record<string,unknown>
  check(Object.entries(expected).every(([k,v])=>record[k]===v),'Unexpected key profile or identity version.')
  const iv=decode(record.iv,12)
  const ciphertext=decode(record.ciphertext,48)
  wrappingKey(key,'decrypt')
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad(did,head),tagLength:128},key,ciphertext)
    .catch(()=>{throw Error('Could not unlock the key with this wallet.')})
  const seed=new Uint8Array(bytes)
  try{current(seed,keys);return seed}
  catch(e){seed.fill(0);throw e}
}

export function signSave(bundle:Bundle,seed:Uint8Array,origin:string,userId:string,previous:string|null,published:boolean):string{
  const {did,head,keys}=verify(bundle)
  current(seed,keys)
  check(typeof origin==='string' && /^https?:\/\//.test(origin) && new URL(origin).origin===origin &&
    typeof userId==='string' && userId.length>0 && (previous===null || typeof previous==='string' && previous.length>0)
    && typeof published==='boolean','Invalid save parameters.')
  const payload=JSON.stringify(['zweb.solo.save/1',origin,userId,did,head,previous,published])
  return encode(sign(seed,encoder.encode(payload)))
}
