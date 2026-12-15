// An untrusted mailbox only sees a distinct opaque slot per direction and a
// sealed message. Callers authenticate the transcript before using any reply.
import {decode} from './authority.ts'
import {post,ProviderUnavailable} from './wire.ts'

const maxEncoded=Math.ceil(6.5*1024*1024*4/3)
const maxLifetime=330_000
const malformed=()=>new Error('Invalid device relay response.')

function validMessage(value:unknown):asserts value is string{
  if(typeof value!=='string'||value.length<38||value.length>maxEncoded||
     !/^[A-Za-z0-9_-]+$/.test(value))throw Error('Invalid sealed device message.')
  // Validate final base64url quantum, including unused bits, without decoding
  // a whole envelope that the pairing code will also need to decode.
  decode(value.slice(Math.floor((value.length-1)/4)*4))
}

async function request(origin:string,slot:string,signal?:AbortSignal,packet?:{ciphertext:string,expires:number}){
  if(typeof slot!=='string'||!/^sha256:[a-f0-9]{64}$/.test(slot))throw Error('Invalid device relay slot.')
  const input={slot,...packet}
  for(let attempt=0;attempt<3;attempt++){
    signal?.throwIfAborted()
    let active=signal
    if(packet){
      const remaining=packet.expires-Date.now()
      if(!Number.isSafeInteger(packet.expires)||remaining<=0||remaining>maxLifetime)
        throw Error('Invalid or expired device invitation.')
      const deadline=AbortSignal.timeout(remaining)
      active=signal?AbortSignal.any([signal,deadline]):deadline
    }
    try{
      const reply=await post(origin,packet?'relay/put':'relay/get',input,active)
      active?.throwIfAborted()
      if(Object.keys(reply).length!==1||!Object.hasOwn(reply,packet?'ok':'ciphertext'))throw malformed()
      return reply
    }catch(error){
      active?.throwIfAborted()
      // Only retry transport failures and 5xx. Both reads and identical
      // writes are idempotent, even if a reply was lost after the write.
      if(error instanceof ProviderUnavailable){
        if(error.status===429)throw Error('Device relay is busy. Try again later.')
        continue
      }
      if(error instanceof Error&&'status' in error&&error.status===409)
        throw Error('Device link already used. Start again.')
      throw malformed()
    }
  }
  throw Error('Device relay unavailable. Check the address on both devices.')
}

export async function put(origin:string,slot:string,ciphertext:string,expires:number,signal?:AbortSignal):Promise<void>{
  validMessage(ciphertext)
  const reply=await request(origin,slot,signal,{ciphertext,expires})
  if(reply.ok!==true)throw malformed()
}

export async function get(origin:string,slot:string,signal?:AbortSignal):Promise<string|null>{
  const {ciphertext}=await request(origin,slot,signal)
  if(ciphertext===null)return null
  validMessage(ciphertext)
  return ciphertext
}
