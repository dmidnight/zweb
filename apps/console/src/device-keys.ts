// The browser keeps a non-exportable wrapping key. A passkey is a user
// verification gesture, never the entropy source for files or ML-DSA.
import {bytes} from '../../../packages/kernel/index'
import {devicePublic,signDevice} from './device-signature'

type Wrapped={version:1,key:CryptoKey,iv:Uint8Array<ArrayBuffer>,data:ArrayBuffer}
function encode(bytes:Uint8Array){
 return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
}
function decode(value:string){
 if(!/^[A-Za-z0-9_-]{43}$/.test(value))throw Error('Invalid wallet storage key.')
 const b=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
 if(encode(b)!==value||!b.some(Boolean))throw Error('Invalid wallet storage key.')
 return b
}
async function record(name:string,add?:Wrapped){
 const db=await new Promise<IDBDatabase>((resolve,reject)=>{
  const req=indexedDB.open('zweb.device/1',1)
  req.onupgradeneeded=()=>req.result.createObjectStore('keys')
  req.onsuccess=()=>resolve(req.result)
  req.onerror=()=>reject(Error('Allow persistent site storage to use this wallet.'))
 })
 try{
  return await new Promise<Wrapped|undefined>((resolve,reject)=>{
   const tx=db.transaction('keys',add?'readwrite':'readonly')
   const store=tx.objectStore('keys')
   const op=add?store.add(add,name):store.get(name)
   tx.oncomplete=()=>resolve(add??op.result)
   tx.onabort=()=>reject(Error('Unable to persist this device key. Existing keys were preserved.'))
  })
 }finally{db.close()}
}
const aad=(name:string)=>bytes(['zweb.device.keys/1',location.origin,name])
async function read(name:string){
 const wrapped=await record(name)
 if(!wrapped)return
 const {version,key,iv,data}=wrapped
 if(version!==1||key.extractable)throw Error('Invalid device key record.')
 const raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad(name)},key,data))
 if(raw.length!==32)throw Error('Corrupt key material.')
 return raw
}
async function store(name:string,seed:Uint8Array<ArrayBuffer>){
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
 const iv=crypto.getRandomValues(new Uint8Array(12))
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(name)},key,seed)
 await record(name,{version:1,key,iv,data})
}
function wallet(id:string){
 if(!/^[A-Za-z0-9_-]{43}$/.test(id))throw Error('Invalid wallet.')
 return 'storage/'+id
}
async function storageSeed(id:string){
 const key=await read(wallet(id))
 if(!key)throw Error('This device does not have the storage key. Restore your wallet kit before opening files.')
 return key
}
export async function storageKey(id:string):Promise<CryptoKey>{
 const key=await storageSeed(id)
 try{return await crypto.subtle.importKey('raw',key,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
 finally{key.fill(0)}
}
export async function exportStorage(id:string){
 const key=await storageSeed(id)
 try{return encode(key)}finally{key.fill(0)}
}
export async function restoreStorage(id:string,value:string){
 const seed=decode(value)
 try{
  const prior=await read(wallet(id))
  if(prior){
   try{if(encode(prior)!==value)throw Error('The kit and this device hold different storage keys. Neither was replaced.')}
   finally{prior.fill(0)}
  }else await store(wallet(id),seed)
 }finally{seed.fill(0)}
}
export async function createDeviceProof(kind:string,requestId:string,challenge:string,response:{id:string},userId?:string){
 if(!response.id||!requestId||!challenge)throw Error('Incomplete authenticator response.')
 const name='signer/'+response.id
 const creating=['register','recover','add'].includes(kind)
 const seed=creating?crypto.getRandomValues(new Uint8Array(32)):await read(name)
 if(!seed)throw Error('This passkey has no signing key in this browser. Use your enrolled browser or recover with a wallet kit. Earlier test accounts require a new wallet.')
 try{
  const devicePublicKey=encode(await devicePublic(seed))
  const message=bytes(['zweb.device/1',location.origin,kind,requestId,challenge,response,devicePublicKey])
  const deviceSignature=encode(await signDevice(seed,message))
  if(creating){
   await store(name,seed)
   if(kind==='register'){
    const secret=crypto.getRandomValues(new Uint8Array(32))
    try{await store(wallet(userId??''),secret)}finally{secret.fill(0)}
   }
  }
  return {devicePublicKey,deviceSignature}
 }finally{seed.fill(0)}
}

// A wallet kit can reproduce this realm-specific ML-KEM key. It never appears
// in a recipient code and is wiped when the local operation finishes.
export async function withHandoverKey<T>(id:string,realm:string,use:(seed:Uint8Array)=>T|Promise<T>){
 const key=await storageSeed(id)
 try{
  const raw=await crypto.subtle.importKey('raw',key,'HKDF',false,['deriveBits'])
  const params={name:'HKDF',hash:'SHA-384',salt:bytes(['zweb.handover.recipient/1',location.origin]),info:bytes([id,realm])}
  const seed=new Uint8Array(await crypto.subtle.deriveBits(params,raw,512))
  try{return await use(seed)}finally{seed.fill(0)}
 }finally{key.fill(0)}
}
