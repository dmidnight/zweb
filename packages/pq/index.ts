/// <reference path="./bindings.d.ts" />
// Pure ML-DSA-65 over exact transcript bytes. Callers own domain separation,
// application limits, key pinning and cleanup of their original signing seeds.
import {device_public,initSync,sign_device,verify_device} from '../../apps/console/public/assets/device_signature.js'
import {wasmBytes} from './asset.ts' with {type:'macro'}

export type PublicKey=JsonWebKey & {kty:'AKP',alg:'ML-DSA-65',pub:string}
const keyBytes=1952,proofBytes=3309,maxMessage=32*1024*1024
let initialized=false
function init(){
  if(initialized)return
  initSync({module:Uint8Array.from(atob(wasmBytes()),c=>c.charCodeAt(0))})
  initialized=true
}
function encode(raw:Uint8Array){
  return btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
}
function decode(value:unknown,size:number){
  if(typeof value!=='string'||value.length!==Math.ceil(size*4/3)||!/^[A-Za-z0-9_-]+$/.test(value))return
  const raw=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  if(raw.length===size&&encode(raw)===value)return raw
}
function checkSeed(seed:Uint8Array){
  if(!(seed instanceof Uint8Array)||seed.length!==32||!seed.some(Boolean))throw Error('Invalid ML-DSA-65 signing seed')
}
function validMessage(data:Uint8Array){
  return data instanceof Uint8Array&&data.length>0&&data.length<=maxMessage
}
export function pub(seed:Uint8Array){
  checkSeed(seed)
  init()
  const result=device_public(seed)
  if(result?.length!==keyBytes)throw Error('ML-DSA-65 public key derivation failed')
  return result
}
export function sign(seed:Uint8Array,data:Uint8Array){
  checkSeed(seed)
  if(!validMessage(data))throw Error('Invalid ML-DSA-65 transcript')
  init()
  const result=sign_device(seed,data)
  if(result?.length!==proofBytes)throw Error('ML-DSA-65 signing failed')
  return result
}
export function verify(publicKey:Uint8Array,data:Uint8Array,signature:Uint8Array):boolean{
  if(!(publicKey instanceof Uint8Array)||publicKey.length!==keyBytes||
     !(signature instanceof Uint8Array)||signature.length!==proofBytes||!validMessage(data))return false
  init()
  return verify_device(publicKey,data,signature)
}
export function jwk(seed:Uint8Array):PublicKey{
  return {kty:'AKP',alg:'ML-DSA-65',pub:encode(pub(seed))}
}
function keyBytesOf(key:unknown){
  if(!key||typeof key!=='object'||Array.isArray(key))return
  const k=key as Record<string,unknown>
  // Match the Rust public-key policy. Optional JOSE metadata may limit the
  // operation, but no other key type, private material or extension is allowed.
  if(k.kty!=='AKP'||k.alg!=='ML-DSA-65'||!Object.hasOwn(k,'pub')||
     !Object.hasOwn(k,'kty')||!Object.hasOwn(k,'alg')||
     'priv' in k||Object.keys(k).some(field=>!['kty','alg','pub','kid','use','key_ops'].includes(field))||
     ('kid' in k&&(typeof k.kid!=='string'||!k.kid))||('use' in k&&k.use!=='sig')||
     ('key_ops' in k&&(!Array.isArray(k.key_ops)||k.key_ops.length!==1||k.key_ops[0]!=='verify')))return
  const raw=decode(k.pub,keyBytes)
  if(raw?.some(Boolean))return raw
}
export function validKey(key:unknown):key is PublicKey{
  return !!keyBytesOf(key)
}
export function verifyJwk(key:unknown,data:Uint8Array,signature:string):boolean{
  const raw=keyBytesOf(key),proof=decode(signature,proofBytes)
  return !!raw&&!!proof&&verify(raw,data,proof)
}
