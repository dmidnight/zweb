// Offline publisher and reviewer pins are single RFC 9881 ML-DSA-65 SPKIs.
// Verify the exact signed bytes using the same Rust implementation as the wallet.
import {verify} from '../packages/pq/index.ts'
import {sha} from './qualification.ts'

// Fixed DER lengths, id-ml-dsa-65, absent parameters and zero unused bits.
const prefix=Buffer.from('308207b2300b0609608648016503040312038207a100','hex')
const invalid=()=>Error('Expected one ML-DSA-65 public key in SPKI PEM format')
export function publicPin(pem:string){
  if(pem.length>3000)throw invalid()
  const lines=pem.replaceAll('\r\n','\n').split('\n')
  if(lines.at(-1)==='')lines.pop()
  if(lines.shift()!=='-----BEGIN PUBLIC KEY-----'||lines.pop()!=='-----END PUBLIC KEY-----'||
    !lines.every((line,i)=>line.length>0&&line.length<=64&&(i===lines.length-1||line.length===64)))
    throw invalid()
  const body=lines.join('')
  const der=Buffer.from(body,'base64')
  if(der.length!==prefix.length+1952||der.toString('base64')!==body||
    !prefix.equals(der.subarray(0,prefix.length)))throw invalid()
  const key=der.subarray(prefix.length)
  if(!key.some(Boolean))throw invalid()
  return {key,id:sha(der)}
}

export function verifySignature(pin:ReturnType<typeof publicPin>,bytes:Buffer,signature:Buffer){
  return verify(pin.key,bytes,signature)
}
