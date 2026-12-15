// A fresh ML-KEM-768 encapsulation protects each handoff. A pinned ML-DSA-65
// signature authenticates the sender and exact delivery context before opening.
import {createCipheriv,createDecipheriv,createHash,hkdfSync,randomBytes} from 'node:crypto'
import {bytes} from '../packages/kernel/index.ts'
import {validWorkloadKey} from '../packages/kernel/delegation.ts'
import {verifyJwk} from '../packages/pq/index.ts'
import * as kem from '../packages/kem/index.ts'
import {newSecret,publicKey,signWorkload} from './workload.ts'

const profile='zweb.factory.context/1'
const kemSize=1088,saltSize=32,nonceSize=12,tagSize=16,maxBody=32768
const overhead=kemSize+saltSize+nonceSize+tagSize
export type Credentials={secret:string,exchange:string}
export type Public={signing:string,exchange:string}
export type Handoff={context:string,signature:string}

export function newPair():Credentials {
  const seed=crypto.getRandomValues(new Uint8Array(64))
  try{return {secret:newSecret(),exchange:Buffer.from(seed.buffer).toString('base64url')}}
  finally{seed.fill(0)}
}

function decode(value:string,length:number){
  if(typeof value!=='string'||value.length!==Math.ceil(length*4/3))throw Error('Invalid factory key encoding')
  const raw=Buffer.from(value,'base64url')
  if(raw.length!==length||raw.toString('base64url')!==value){
    raw.fill(0)
    throw Error('Invalid factory key encoding')
  }
  return raw
}
export function publicPair(own:Credentials):Public {
  const seed=decode(own.exchange,64)
  try{return {signing:publicKey(own.secret),exchange:Buffer.from(kem.pub(seed)).toString('base64url')}}
  finally{seed.fill(0)}
}
export function checkPeer(peer:Public){
  if(!peer||Object.keys(peer).length!==2||!validWorkloadKey(peer.signing)||!kem.valid(decode(peer.exchange,1184)))
    throw Error('Invalid workload keys')
}
function binding(sender:Public,recipient:Public,purpose:string) {
  if(sender.signing===recipient.signing||sender.exchange===recipient.exchange)throw Error('Distinct workloads required')
  if(typeof purpose!=='string'||!purpose.trim()||purpose.length>1024)throw Error('Missing or invalid factory context')
  return [profile,sender,recipient,purpose]
}
function derive(shared:Uint8Array,salt:Buffer,scope:unknown,encapsulation:Uint8Array){
  try{
    const aad=bytes([scope,Buffer.from(encapsulation).toString('base64url')])
    const key=Buffer.from(hkdfSync('sha384',shared,salt,createHash('sha384').update(aad).digest(),32))
    return {key,aad}
  }finally{shared.fill(0)}
}
export function seal(own:Credentials,peer:Public,purpose:string,body:unknown):Handoff {
  checkPeer(peer)
  const scope=binding(publicPair(own),peer,purpose)
  const payload=JSON.stringify(body)
  if(payload===undefined||Buffer.byteLength(payload)>maxBody)throw Error('Invalid factory payload')
  const salt=randomBytes(saltSize),nonce=randomBytes(nonceSize)
  const {ciphertext,shared}=kem.encapsulate(decode(peer.exchange,1184))
  const {key,aad}=derive(shared,salt,scope,ciphertext)
  try{
    const cipher=createCipheriv('aes-256-gcm',key,nonce)
    cipher.setAAD(aad)
    const context=Buffer.concat([ciphertext,salt,nonce,cipher.update(payload,'utf8'),cipher.final(),cipher.getAuthTag()]).toString('base64url')
    return {context,signature:signWorkload(own.secret,[scope,context])}
  }finally{key.fill(0)}
}
export function open(own:Credentials,peer:Public,purpose:string,handoff:Handoff):unknown {
  checkPeer(peer)
  const scope=binding(peer,publicPair(own),purpose)
  const {context,signature}=handoff
  if(Object.keys(handoff).length!==2||typeof context!=='string'||context.length>Math.ceil((maxBody+overhead)*4/3)||
    !verifyJwk({kty:'AKP',alg:'ML-DSA-65',pub:peer.signing},bytes([scope,context]),signature))
    throw Error('Invalid factory signature')
  const raw=Buffer.from(context,'base64url')
  if(raw.length<=overhead||raw.toString('base64url')!==context)throw Error('Invalid factory envelope')
  const ciphertext=raw.subarray(0,kemSize),salt=raw.subarray(kemSize,kemSize+saltSize)
  const nonce=raw.subarray(kemSize+saltSize,overhead-tagSize)
  const seed=decode(own.exchange,64)
  try{
    const {key,aad}=derive(kem.decapsulate(seed,ciphertext),salt,scope,ciphertext)
    try{
      const decipher=createDecipheriv('aes-256-gcm',key,nonce,{authTagLength:tagSize})
      decipher.setAAD(aad)
      decipher.setAuthTag(raw.subarray(-tagSize))
      const body=Buffer.concat([decipher.update(raw.subarray(overhead-tagSize,-tagSize)),decipher.final()])
      try{return JSON.parse(body.toString('utf8'))}finally{body.fill(0)}
    }finally{key.fill(0)}
  }finally{seed.fill(0)}
}
