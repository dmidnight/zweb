// Browser/Bun current signing key transport. Recovery shares are independent.
// Callers own the seed buffers and must clear them after use.
import {ed25519} from '@noble/curves/ed25519'
import {type Bundle, verify, publicKey} from './index.ts'

const suite = {
  profile:'web5.keyfile/1',
  kdf:'PBKDF2-SHA-256',
  iterations:600000,
  algorithm:'AES-256-GCM'
} as const

export type KeyFile = typeof suite & {
  did:string
  head:string
  salt:string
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
async function derive(passphrase:string,salt:Uint8Array<ArrayBuffer>,usage:'encrypt'|'decrypt'){
  check(typeof passphrase==='string' && passphrase.isWellFormed() && Array.from(passphrase.trim()).length>=14,
    'Use a passphrase of at least 14 characters.')
  const bytes=encoder.encode(passphrase)
  try {
    const material=await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey'])
    return crypto.subtle.deriveKey(
      {name:'PBKDF2',hash:'SHA-256',iterations:suite.iterations,salt},material,
      {name:'AES-GCM',length:256},false,[usage])
  }finally{bytes.fill(0)}
}

export async function lock(bundle:Bundle,seed:Uint8Array,passphrase:string):Promise<KeyFile>{
  const {did,head,keys}=verify(bundle)
  const salt=crypto.getRandomValues(new Uint8Array(16))
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const copy=new Uint8Array(seed)
  try{
    current(copy,keys)
    const key=await derive(passphrase,salt,'encrypt')
    const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(did,head),tagLength:128},key,copy)
    return {...suite,did,head,salt:encode(salt),iv:encode(iv),ciphertext:encode(new Uint8Array(ciphertext))}
  }finally{copy.fill(0)}
}

export async function unlock(bundle:Bundle,file:unknown,passphrase:string):Promise<Uint8Array>{
  const {did,head,keys}=verify(bundle)
  const expected={...suite,did,head}
  const fields=[...Object.keys(expected),'salt','iv','ciphertext']
  check(file!==null && typeof file==='object' && !Array.isArray(file) &&
    Object.keys(file).length===fields.length && fields.every(k=>Object.hasOwn(file,k)),
    'Invalid key file.')
  const record=file as Record<string,unknown>
  check(Object.entries(expected).every(([k,v])=>record[k]===v),'Unexpected key profile or identity version.')
  const salt=decode(record.salt,16)
  const iv=decode(record.iv,12)
  const ciphertext=decode(record.ciphertext,48)
  const key=await derive(passphrase,salt,'decrypt')
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad(did,head),tagLength:128},key,ciphertext)
    .catch(()=>{throw Error('Could not unlock the key. Check the passphrase and key file.')})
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
  const payload=JSON.stringify(['web5.portable.v1',origin,userId,did,head,previous,published])
  return encode(ed25519.sign(encoder.encode(payload),seed))
}
