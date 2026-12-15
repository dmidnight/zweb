// A public recipient code grants encryption only. Verify the enclosed journal
// against independent signing and head pins before acting on any of its data.
import * as kem from '../kem/index.ts'

const profile='zweb.handover.mlkem768.hkdf384.aes256gcm/1'
type Purpose='exit'|'review'
export type Archive={profile:typeof profile,encapsulation:string,salt:string,iv:string,ciphertext:string}
const encoder=new TextEncoder()
const bytes=(value:unknown)=>encoder.encode(JSON.stringify(value))
export const archiveLimit=32*1024*1024
const maxCiphertext=archiveLimit-2048 // room for the encapsulation and envelope fields
const encode=(value:Uint8Array)=>value.toBase64({alphabet:'base64url',omitPadding:true})
function check(ok:unknown,why='Invalid encrypted handover.'):asserts ok{if(!ok)throw Error(why)}
function decode(value:string,size?:number){
  check(typeof value==='string'&&value.length<=(size?Math.ceil(size*4/3):maxCiphertext))
  const data=Uint8Array.fromBase64(value,{alphabet:'base64url'})
  check((size?data.length===size:data.length>16)&&encode(data)===value)
  return data
}

function realm(target:string){
  check(typeof target==='string'&&/^[a-zA-Z0-9_-]{8,128}$/.test(target),'Invalid receiving realm.')
}
export function recipient(seed:Uint8Array,target:string){
  realm(target)
  check(seed.length===64&&seed.some(Boolean),'Invalid receiving key.')
  return ['zweb-receive-1',target,encode(kem.pub(seed))].join('.')
}
function parse(invite:string,target?:string){
  check(typeof invite==='string'&&invite.length<=1800,'Invalid recipient code.')
  const parts=invite.split('.')
  check(parts.length===3&&parts[0]==='zweb-receive-1','Invalid recipient code.')
  realm(parts[1])
  check(target===undefined||target===parts[1],'The recipient code belongs to a different realm.')
  const publicKey=decode(parts[2],1184)
  check(kem.valid(publicKey),'Invalid ML-KEM-768 recipient key.')
  return publicKey
}
export async function fingerprint(invite:string){
  parse(invite)
  const digest=await crypto.subtle.digest('SHA-256',encoder.encode(invite))
  return 'sha256:'+new Uint8Array(digest).toHex()
}
async function derive(shared:Uint8Array<ArrayBuffer>,invite:string,purpose:Purpose,
  encapsulation:string,salt:Uint8Array<ArrayBuffer>,iv:Uint8Array<ArrayBuffer>){
  try{
    const info=await crypto.subtle.digest('SHA-384',bytes([profile,purpose,invite,encapsulation]))
    const raw=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey'])
    const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt,info},raw,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt'])
    return {key,params:{name:'AES-GCM',iv,additionalData:info}}
  }finally{shared.fill(0)}
}

export async function seal(payload:unknown,invite:string,purpose:Purpose,target?:string):Promise<Archive>{
  const publicKey=parse(invite,target)
  const body=bytes(payload)
  try{
    check(body.length>0&&Math.ceil((body.length+16)*4/3)<=maxCiphertext,'Encrypted archive exceeds 32 MiB.')
    const salt=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12))
    const pair=kem.encapsulate(publicKey)
    const encapsulation=encode(pair.ciphertext)
    const {key,params}=await derive(pair.shared,invite,purpose,encapsulation,salt,iv)
    const data=await crypto.subtle.encrypt(params,key,body)
    return {profile,encapsulation,salt:encode(salt),iv:encode(iv),ciphertext:encode(new Uint8Array(data))}
  }finally{body.fill(0)}
}
export async function open(input:unknown,seed:Uint8Array,target:string,purpose:Purpose){
  const doc=input as Archive
  check(doc?.profile===profile&&Object.keys(doc).length===5,'Unknown handover format.')
  const invite=recipient(seed,target)
  const encapsulation=decode(doc.encapsulation,1088),salt=decode(doc.salt,32),iv=decode(doc.iv,12),data=decode(doc.ciphertext)
  const {key,params}=await derive(kem.decapsulate(seed,encapsulation),invite,purpose,doc.encapsulation,salt,iv)
  const raw=new Uint8Array(await crypto.subtle.decrypt(params,key,data)
    .catch(()=>{throw Error('This handover is damaged or addressed to a different recipient.')}))
  try{return new TextDecoder('utf-8',{fatal:true}).decode(raw)}finally{raw.fill(0)}
}
