// Test-only ephemeral authenticators for approvals exported across services.
import assert from 'node:assert/strict'
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {bytes,hash as digest} from '../packages/kernel/index.ts'
import {pub,sign as signDevice} from '../packages/pq/index.ts'
import type {Data} from '../packages/types.ts'

export const origin='http://localhost:4180'
const hash=(bytes:string|Uint8Array)=>createHash('sha256').update(bytes).digest()

// The authenticator proves local user verification. A separate ML-DSA-65
// device signer binds each assertion to its wallet request.
export function wallet(name:string){
  const id=randomBytes(32).toString('base64url')
  const credentialId=randomBytes(32).toString('base64url')
  const keys=generateKeyPairSync('ec',{namedCurve:'P-256'})
  const {x,y}=keys.publicKey.export({format:'jwk'})
  assert(x && y)
  // Canonical COSE_Key map {1:2,3:-7,-1:1,-2:x,-3:y} for ES256.
  const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(x,'base64url'),
    Buffer.from('225820','hex'),Buffer.from(y,'base64url')])
  const publicKey=cose.toString('base64url')
  const seed=randomBytes(32),devicePublicKey=Buffer.from(pub(seed)).toString('base64url')
  const fingerprint=digest(['zweb.device-binding/1',publicKey,devicePublicKey])
  function approve(op:string,input:Data){
    const checksum=digest(['web5.command.v1','/api/org/'+op,input])
    const nonce=randomBytes(32).toString('base64url')
    const challenge=hash(JSON.stringify(['web5.approve.v1',id,checksum,nonce])).toString('base64url')
    const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge,origin}))
    const auth=Buffer.concat([hash('localhost'),Buffer.from([5,0,0,0,0])])
    const response={userHandle:id,clientDataJSON:client.toString('base64url'),authenticatorData:auth.toString('base64url'),
      signature:sign('sha256',Buffer.concat([auth,hash(client)]),keys.privateKey).toString('base64url')}
    const assertion={type:'public-key',id:credentialId,rawId:credentialId,response,clientExtensionResults:{}}
    const requestId=randomBytes(32).toString('base64url')
    const message=bytes(['zweb.device/1',origin,'approve',requestId,challenge,assertion,devicePublicKey])
    const deviceSignature=Buffer.from(signDevice(seed,message)).toString('base64url')
    return {type:'web5.approve.v1',userId:id,credentialId,nonce,origin,challenge,digest:checksum,rpID:'localhost',
      publicKey,assertion,requestId,devicePublicKey,deviceSignature}
  }
  return {user:{id,name},fingerprint,approve}
}
