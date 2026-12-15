// The browser keeps a non-exportable wrapping key. A passkey is a user
// verification gesture, never the entropy source for files or ML-DSA.
import {bytes} from '../../../packages/kernel/index'
import {devicePublic,signDevice} from './device-signature'
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'

type Wrapped={version:1,key:CryptoKey,iv:Uint8Array<ArrayBuffer>,data:ArrayBuffer,userHandle?:string,fingerprint?:string}
function encode(bytes:Uint8Array){
 return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
}
function decode(value:string){
 if(!/^[A-Za-z0-9_-]{43}$/.test(value))throw Error('Invalid wallet storage key.')
 const b=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
 if(encode(b)!==value||!b.some(Boolean))throw Error('Invalid wallet storage key.')
 return b
}
function keyStore(){
 return new Promise<IDBDatabase>((resolve,reject)=>{
  const req=indexedDB.open('zweb.device/1',1)
  req.onupgradeneeded=()=>req.result.createObjectStore('keys')
  req.onsuccess=()=>resolve(req.result)
  req.onerror=()=>reject(Error('Allow persistent site storage to use this wallet.'))
 })
}
// Read key names only. A synced passkey can be present even when its signing
// key is in another browser profile. Never send this inventory to the service.
export async function signerIds(){
 const db=await keyStore()
 try{
  return await new Promise<Set<string>>((resolve,reject)=>{
   const tx=db.transaction('keys','readonly')
   const ids=tx.objectStore('keys').getAllKeys(IDBKeyRange.bound('signer/','signer0',true,true))
   tx.oncomplete=()=>resolve(new Set(ids.result.map(key=>String(key).slice('signer/'.length))))
   tx.onabort=()=>reject(Error('Allow persistent site storage to use this wallet.'))
  })
 }finally{db.close()}
}
async function record(name:string,add?:Wrapped){
 const db=await keyStore()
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
async function wrap(name:string,seed:Uint8Array<ArrayBuffer>):Promise<Wrapped>{
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
 const iv=crypto.getRandomValues(new Uint8Array(12))
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(name)},key,seed)
 return {version:1,key,iv,data}
}
async function store(name:string,seed:Uint8Array<ArrayBuffer>){
 await record(name,await wrap(name,seed))
}
function wallet(id:string){
 if(!/^[A-Za-z0-9_-]{43}$/.test(id))throw Error('Invalid wallet.')
 return 'storage/'+id
}
async function storageSeed(id:string){
 const key=await read(wallet(id))
 if(!key)throw Error('This profile has no file key. Use another enrolled device or restore a wallet kit.')
 return key
}
export async function withFileKey<T>(id:string,use:(seed:Uint8Array<ArrayBuffer>)=>Promise<T>){
 const seed=await storageSeed(id)
 try{return await use(seed)}finally{seed.fill(0)}
}

// A linked passkey has a unique opaque WebAuthn handle so a synced passkey
// provider can keep both credentials. This hint only narrows the browser
// prompt. The service independently verifies the handle and both signatures.
export async function loginHint(credentialId:string){
 const userHandle=(await record('signer/'+credentialId))?.userHandle
 if(userHandle&&/^[A-Za-z0-9_-]{43}$/.test(userHandle))return {credentialId,userHandle}
}
const fingerprint=(key:Uint8Array)=>'sha256:'+bytesToHex(sha256(key))
const resolved=new Map<string,string>()
// Local labels only. Authentication always verifies the actual signer.
// Records created before the label was stored are resolved on first use,
// without rewriting device key material in an existing profile.
export async function localSignerFingerprints():Promise<Set<string>>{
 const found=new Set<string>()
 for(const id of await signerIds()){
  const name='signer/'+id
  let value=(await record(name))?.fingerprint??resolved.get(id)
  if(!value){
   const seed=await read(name)
   if(!seed)continue
   try{
    value=fingerprint(await devicePublic(seed))
    resolved.set(id,value)
   }finally{seed.fill(0)}
  }
  found.add(value)
 }
 return found
}
const pinName=(account:string)=>'zweb.storage.pin/'+account
export function storagePin(account:string){
 const pin=localStorage.getItem(pinName(account))
 if(pin!==null&&!/^sha256:[a-f0-9]{64}$/.test(pin))throw Error('Invalid storage provider pin.')
 return pin
}
function pinStorage(account:string,pin:string|null){
 const saved=storagePin(account)
 if(pin===null)return
 if(!/^sha256:[a-f0-9]{64}$/.test(pin))throw Error('Invalid storage provider pin.')
 if(saved!==null&&saved!==pin)throw Error('This profile trusts a different storage provider. Existing keys were preserved.')
 if(saved===null)localStorage.setItem(pinName(account),pin)
 if(storagePin(account)!==pin)throw Error('Could not save the storage provider pin.')
}

// Create both wrapped records before opening the transaction. IndexedDB can
// commit while awaiting Web Crypto, so only IDB requests run inside it. An
// existing file key is reusable only if identical. We never replace it.
export async function installLinkedKeys(id:string,credentialId:string,handle:string,
 signer:Uint8Array<ArrayBuffer>,files:Uint8Array<ArrayBuffer>,pin:string|null,signal:AbortSignal){
 if(!/^[A-Za-z0-9_-]{1,1364}$/.test(credentialId)||!/^[A-Za-z0-9_-]{43}$/.test(handle)||
    [signer,files].some(key=>key.length!==32||!key.some(Boolean)))throw Error('Invalid linked key.')
 const account=wallet(id),signing='signer/'+credentialId
 const prior=await read(account)
 if(prior){
  let diff=0
  for(let i=0;i<files.length;i++)diff|=prior[i]^files[i]
  prior.fill(0)
  if(diff)throw Error('This device has a different file key. Existing keys were preserved.')
 }
 const first=await wrap(signing,signer)
 first.fingerprint=fingerprint(await devicePublic(signer))
 const second=prior?undefined:await wrap(account,files)
 const db=await keyStore()
 try{
  signal.throwIfAborted()
  await new Promise<void>((resolve,reject)=>{
   const tx=db.transaction('keys','readwrite')
   const store=tx.objectStore('keys')
   tx.oncomplete=()=>resolve()
   tx.onabort=()=>reject(Error('Could not save the linked keys. Existing keys were preserved.'))
   // A racing insertion aborts both writes. Check the file trust pin after
   // both inserts succeed, while the key transaction can still be aborted.
   try{
    if(second)store.add(second,account)
    store.add({...first,userHandle:handle},signing).onsuccess=()=>{
     try{signal.throwIfAborted();pinStorage(id,pin)}
     catch(error){tx.abort();reject(error)}
    }
   }catch(error){tx.abort();reject(error)}
  })
 }finally{db.close()}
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
 if(!seed)throw Error('This passkey belongs to a different profile. Choose Link this device and approve from an enrolled device.')
 try{
  const raw=await devicePublic(seed)
  const devicePublicKey=encode(raw)
  const message=bytes(['zweb.device/1',location.origin,kind,requestId,challenge,response,devicePublicKey])
  const deviceSignature=encode(await signDevice(seed,message))
  if(creating){
   // A profile with one enrolled passkey can ask for it directly, even
   // when a synchronized passkey manager also offers the other devices.
   await record(name,{...await wrap(name,seed),userHandle:userId,fingerprint:fingerprint(raw)})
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
