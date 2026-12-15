// Worker-only signing. No wallet credential or browser session enters this path.
import {randomBytes,randomUUID} from 'node:crypto'
import {jwk,sign as signMlDsa} from '../packages/pq/index.ts'
import {bytes,hash} from '../packages/kernel/index.ts'

export function newSecret(){
  const seed=randomBytes(32)
  try{return seed.toString('base64url')}finally{seed.fill(0)}
}
function signingSeed(encoded:string){
  if(typeof encoded!=='string'||encoded.length!==43)throw Error('Invalid workload signing seed')
  const seed=Buffer.from(encoded,'base64url')
  if(seed.length!==32||seed.toString('base64url')!==encoded){
    seed.fill(0)
    throw Error('Invalid workload signing seed')
  }
  return seed
}
export function publicKey(privateKey:string){
  const seed=signingSeed(privateKey)
  try{return jwk(seed).pub}finally{seed.fill(0)}
}
export function signWorkload(privateKey:string,transcript:unknown){
  const seed=signingSeed(privateKey)
  try{return Buffer.from(signMlDsa(seed,bytes(transcript))).toString('base64url')}finally{seed.fill(0)}
}
export function signRequest(privateKey:string,origin:string,path:string,body:Record<string,unknown>){
  if(!['command','offers','context','effects'].some(op=>path==='/api/machine/'+op)||
     !body||typeof body!=='object'||Array.isArray(body)||Object.hasOwn(body,'proof'))
    throw Error('Invalid workload request')
  const pub=publicKey(privateKey)
  const expiresAt=new Date(Date.now()+90000).toISOString()
  const fields=path==='/api/machine/command'?body:{...body,nonce:randomUUID()}
  const type='zweb.machine/1'
  const transcript=[type,origin,path,fields,expiresAt]
  const digest=hash(transcript)
  const signature=signWorkload(privateKey,transcript)
  return {...fields,proof:{type,userId:'machine:'+hash(pub).slice(7),publicKey:pub,digest,origin,expiresAt,signature}}
}
