// Profile metadata is visible on the lock screen. Only a non-exportable
// local HKDF key, public passkey verification material, and an authenticated
// ciphertext go to IndexedDB. A PRF-enabled passkey is additionally required
// to derive the AES key, even if another client can open that database.
import {bytes} from '../../../packages/kernel/index.ts'
import type {Authority} from '../../../packages/wallet/authority.ts'
import type {Passkey} from './local-passkey'

export type Bytes=Uint8Array<ArrayBuffer>
export type Controls={controller:Bytes,successor:Bytes}
export type Secrets={seed:Bytes,files:Bytes}&Partial<Controls>
export type Profile={name:string,did:string}
export type Binding=Profile&{passkey:Passkey}
export type VaultRecord=Binding&{wrap:CryptoKey,revision:string,iv:Bytes,ciphertext:ArrayBuffer}
const domain='zweb.local.vault/1'

export function wipe(keys:Partial<Secrets>){
  keys.seed?.fill(0)
  keys.files?.fill(0)
  keys.controller?.fill(0)
  keys.successor?.fill(0)
}

export function checkSecrets(keys:Secrets){
  if(Boolean(keys.controller)!==Boolean(keys.successor))throw Error('Incomplete controller keys.')
  const materials=[keys.seed,keys.files]
  if(keys.controller&&keys.successor)materials.push(keys.controller,keys.successor)
  for(const [i,key] of materials.entries()){
    if(!(key instanceof Uint8Array)||key.length!==32||!key.some(Boolean))throw Error('Invalid wallet secret.')
    for(const previous of materials.slice(0,i)){
      let diff=0
      for(let j=0;j<32;j++)diff|=key[j]^previous[j]
      if(diff===0)throw Error('Wallet keys must be independent.')
    }
  }
}

export async function wrappingKey(){
  const random=crypto.getRandomValues(new Uint8Array(32))
  try{return await crypto.subtle.importKey('raw',random,'HKDF',false,['deriveKey'])}
  finally{random.fill(0)}
}

export async function vaultKey(origin:string,wrap:CryptoKey,{did,passkey}:Binding,prf?:Bytes){
  try{
    if(wrap.extractable||wrap.algorithm.name!=='HKDF'||typeof passkey.prf!=='boolean'||
        passkey.prf!==Boolean(prf)||prf&&(prf.length!==32||!prf.some(Boolean)))
      throw Error('This profile requires its original key protection.')
    const info=bytes([domain,'unlock',origin,did,passkey.id,passkey.handle,passkey.publicKey,passkey.prf])
    return await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt:prf??new Uint8Array(48),info},
      wrap,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
  }finally{prf?.fill(0)}
}

function aad(origin:string,{did,name,passkey}:Binding,revision:string) {
  return bytes([domain,'envelope',origin,did,name,passkey,revision])
}

// Use binary framing for key material so no seed is copied into an immutable
// JSON/base64 string. The authority includes service pins and the policy log.
export async function seal(origin:string,wrap:CryptoKey,key:CryptoKey,binding:Binding,authority:Authority,
    keys:Secrets,prior:Authority[]=[]):Promise<VaultRecord>{
  checkSecrets(keys)
  // Old deletion proofs must be checked against policies this profile actually
  // pinned. Their DID histories are prefixes, so store the common log once.
  const epochs=prior.map(({bundle,events})=>({length:bundle.events.length,events}))
  const metadata=bytes({authority,epochs})
  const count=keys.controller?4:2
  const plaintext=new Uint8Array(1+count*32+metadata.length)
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const revision=crypto.randomUUID()
  const header={did:binding.did,name:binding.name,passkey:binding.passkey}
  try{
    plaintext[0]=count
    plaintext.set(keys.seed,1)
    plaintext.set(keys.files,33)
    if(keys.controller&&keys.successor){
      plaintext.set(keys.controller,65)
      plaintext.set(keys.successor,97)
    }
    plaintext.set(metadata,1+count*32)
    const ciphertext=await crypto.subtle.encrypt({
      name:'AES-GCM',iv,additionalData:aad(origin,header,revision)
    },key,plaintext)
    return {...header,wrap,revision,iv,ciphertext}
  }finally{plaintext.fill(0);metadata.fill(0)}
}

export async function open(origin:string,row:VaultRecord,key:CryptoKey):Promise<{authority:Authority,keys:Secrets,prior:Authority[]}>{
  const {iv,revision,ciphertext}=row
  const plaintext=new Uint8Array(await crypto.subtle.decrypt({
    name:'AES-GCM',iv,additionalData:aad(origin,row,revision)
  },key,ciphertext))
  try{
    const count=plaintext[0]
    if((count!==2&&count!==4)||plaintext.length<=1+count*32)throw Error('Invalid local vault.')
    const {authority,epochs}:{authority:Authority,epochs:{length:number,events:Authority['events']}[]}=
      JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(plaintext.subarray(1+count*32)))
    let previous=0
    const prior=epochs.map(({length,events})=>{
      if(!Number.isSafeInteger(length)||length<=previous||length>=authority.bundle.events.length)
        throw Error('Invalid local policy history.')
      previous=length
      return {bundle:{...authority.bundle,events:authority.bundle.events.slice(0,length)},events}
    })
    const keys={seed:plaintext.slice(1,33),files:plaintext.slice(33,65),
      ...count===4?{controller:plaintext.slice(65,97),successor:plaintext.slice(97,129)}:{}}
    try{checkSecrets(keys)}
    catch(error){wipe(keys);throw error}
    return {authority,keys,prior}
  }finally{plaintext.fill(0)}
}
