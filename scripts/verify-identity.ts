#!/usr/bin/env bun
// Offline verification only. The host and the first trusted digest must be
// authenticated separately. An unpinned export can be internally consistent
// even if it has been replaced or truncated.
import {createPublicKey,verify,type KeyObject} from 'node:crypto'
import {parseExport} from '../apps/verifier/index.ts'

type Fields = Record<string,unknown>
type Signer = {kid:string,key:KeyObject}
function check(ok:unknown, message:string):asserts ok {
  if(!ok) throw Error(message)
}
function object(value:unknown):asserts value is Fields {
  check(value!==null && typeof value==='object' && !Array.isArray(value),'Expected object')
}
function canonical(value:unknown):string {
  return JSON.stringify(value,(_,v:unknown)=>{
    if(v===null || typeof v!=='object'||Array.isArray(v))return v
    return Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0))
  })
}
const hash=(value:unknown)=>'sha256:'+new Bun.CryptoHasher('sha256').update(canonical(value)).digest('hex')
const encode=(value:unknown)=>Buffer.from(canonical(value)).toString('base64url')
function decode(value:unknown,size:number){
  check(typeof value==='string' && value.length===Math.ceil(size*4/3),'Invalid encoding')
  const buffer=Buffer.from(value,'base64url')
  check(buffer.length===size && buffer.toString('base64url')===value,'Noncanonical encoding')
  return buffer
}
function validate(signer:Signer,kind:'proof'|'successor',digest:string,jws:unknown){
  const header=encode({alg:'ES256',typ:'web5-identity+jws',kid:signer.kid})
  const payload=encode({protocol:'web5.identity/1',kind,digest})
  const input=header+'.'+payload
  check(typeof jws==='string' && jws.startsWith(input+'.'),'Unexpected '+kind+' statement')
  const signature=decode(jws.slice(input.length+1),64)
  // Pin the exact representation emitted by the Rust signer.
  const order=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
  check(BigInt('0x'+signature.subarray(32).toString('hex'))<=order/2n &&
    verify('sha256',Buffer.from(input),{key:signer.key,dsaEncoding:'ieee-p1363'},signature),'Invalid '+kind+' signature')
}

export function verifyIdentity(input:unknown,pin?:string){
  object(input)
  const {did,version,document,history}=input
  check(typeof did==='string','Missing DID')
  const match=/^did:web:([a-z0-9.-]+(?:%3A[0-9]+)?):identities:([\w-]{43})$/.exec(did)
  check(match,'Invalid wallet DID')
  const host=match[1].replace('%3A',':')
  const site=new URL('https://'+host)
  check(site.host===host && !/^[\d.]+$/.test(site.hostname),'Invalid DID host')
  decode(match[2],32)
  const local=site.hostname==='localhost'
  const location='://'+host+'/identities/'+match[2]+'/did.json'
  check(Object.keys(input).length===6 && input.local===local &&
    (input.url==='https'+location || local && input.url==='http'+location),'Invalid resolution metadata')
  check(Array.isArray(history)&&version===history.length&&version>0&&version<=128,'Invalid history length')
  let prior:Signer|undefined
  let head:string|null=null
  let pinMatched=false
  const seen=new Set<string>()
  for(const [i,row] of history.entries()){
    object(row)
    const {proof,successor,...statement}=row
    const {publicKeyJwk:jwk,at,kid}=statement
    check(Object.keys(row).length===8 && statement.did===did && statement.version===i+1 &&
      statement.previous===head && kid===did+'#key-'+(i+1),'Broken history at version '+(i+1))
    check(typeof at==='string' && Number.isFinite(Date.parse(at)) && new Date(at).toISOString()===at,'Invalid timestamp')
    object(jwk)
    check(Object.keys(jwk).length===4 && jwk.kty==='EC' && jwk.crv==='P-256','Invalid public key')
    decode(jwk.x,32)
    decode(jwk.y,32)
    check(!seen.has(hash(jwk)),'Signing key reused')
    seen.add(hash(jwk))
    const signer:Signer={kid,key:createPublicKey({key:jwk,format:'jwk'})}
    const digest=hash(statement)
    validate(signer,'proof',digest,proof)
    if(prior) validate(prior,'successor',digest,successor)
    else check(successor===null,'Unexpected predecessor')
    head=hash(row)
    pinMatched ||= head===pin
    prior=signer
  }
  check(prior && head,'Missing signing key')
  check(pin===undefined || pinMatched,'Trusted digest missing. Possible rollback or fork.')
  const {kid}=prior
  const expected={
    '@context':['https://www.w3.org/ns/did/v1','https://w3id.org/security/suites/jws-2020/v1'],
    id:did,
    verificationMethod:[{id:kid,type:'JsonWebKey2020',controller:did,publicKeyJwk:history.at(-1).publicKeyJwk}],
    authentication:[kid],assertionMethod:[kid]
  }
  check(canonical(expected)===canonical(document),'Document does not match signed history')
  return {did,version,kid,pinMatched,head}
}

if(import.meta.main){
  try{
    const [path,pin,...extra]=Bun.argv.slice(2)
    check(path && !extra.length,'Usage: bun scripts/verify-identity.ts history.json [sha256:trustedDigest]')
    const file=Bun.file(path)
    check(file.size<=4*1024*1024,'History file too large')
    console.log(JSON.stringify(verifyIdentity(parseExport(await file.text()),pin)))
  }catch(e){
    console.error(e instanceof Error?e.message:'Verification failed')
    process.exitCode=1
  }
}
