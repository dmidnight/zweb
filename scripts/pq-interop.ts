// bun --no-env-file scripts/pq-interop.ts
// Requires the release zweb-authority binary and OpenSSL >= 3.5 on PATH.
// Each implementation generates its own keys. Only public material crosses.
import assert from 'node:assert/strict'
import {mkdtempSync, rmSync, statSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {signManifest} from './attest.ts'
import {publicPin,verifySignature} from './release-signature.ts'

const cli=join(import.meta.dir,'../crates/authority/target/release/zweb-authority')
const openssl=Bun.which('openssl')
if (!openssl) throw Error('Install OpenSSL 3.5 or newer for ML-DSA-65 interoperability')
const dir=mkdtempSync(join(tmpdir(),'zweb-interop-'))
const save=(file:string,data:Buffer|string)=>writeFileSync(join(dir,file),data,{mode:0o600})
function run(exe:string,args:string[],reject=false){
  const p=Bun.spawnSync([exe,...args],{cwd:dir,stdin:'ignore',timeout:15000})
  if (p.exitCode!==(reject?1:0)) throw Error(`${args[0]} unexpectedly exited ${p.exitCode}`)
  return p.stdout
}

// RFC 9881 SubjectPublicKeyInfo for a 1,952-byte ML-DSA-65 key.
const header=Buffer.from('308207b2300b0609608648016503040312038207a100','hex')
const publicLength=1952,signatureLength=3309

function field(text:string){
  const data=Buffer.from(text)
  const len=Buffer.alloc(4)
  len.writeUInt32BE(data.length)
  return Buffer.concat([len,data])
}
function altered(bytes:Buffer,offset:number){
  const copy=Buffer.from(bytes)
  copy[offset]^=1
  return copy
}

try {
  assert.equal(statSync(dir).mode & 0o077,0)
  const version=run(openssl,['version']).toString().trim()
  const algorithms=run(openssl,['list','-signature-algorithms']).toString()
  if (!algorithms.includes('ML-DSA-65')) throw Error('Use OpenSSL 3.5+ with ML-DSA-65 enabled')
  const issued=Math.floor(Date.now()/1000)
  const purpose='interop.verify'
  // Ascending UTF-8 key order, no whitespace, non-ASCII text to catch code-unit lengths.
  const intent={
    audience:'local-test',body:{label:'Zweb · 交互',units:3},challenge:'ab'.repeat(32),
    epoch:1,expires:issued+300,issued,network:'offline',operation:'cd'.repeat(32),
    profile:'zweb.intent/2',purpose
  }
  const wire=JSON.stringify(intent)
  save('intent',wire)
  const transcript=(key:Buffer)=>Buffer.concat([
    Buffer.from('zweb.ml-dsa-65/1\0'),key,field(purpose),field(intent.profile),field(wire)
  ])

  // Zweb signs. OpenSSL checks independently framed bytes.
  const pub=run(cli,['keygen','rust.key'])
  const rustKey=Buffer.from(JSON.parse(pub.toString()) as string,'hex')
  const proof=run(cli,['sign','rust.key','intent'])
  const result=JSON.parse(proof.toString()) as {key:string,signature:string}
  assert.equal(result.key,rustKey.toString('hex'))
  const rustSig=Buffer.from(result.signature,'hex')
  const sent=transcript(rustKey)
  save('message',sent)
  save('tampered',altered(sent,sent.length-1))
  assert.equal(rustKey.length,publicLength)
  assert.equal(rustSig.length,signatureLength)
  assert.equal(statSync(join(dir,'rust.key')).size,32)
  save('public.der',Buffer.concat([header,rustKey]))
  save('signature',rustSig)
  const verify=['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey','public.der','-sigfile','signature','-in']
  run(openssl,[...verify,'message'])
  assert.match(run(openssl,[...verify,'tampered'],true).toString(),/Signature Verification Failure/i)
  let rejected=1

  // OpenSSL signs. Zweb verifies against an independently pinned quorum.
  const privateFile='openssl.pem'
  run(openssl,['genpkey','-algorithm','ML-DSA-65','-out',privateFile])
  assert.equal(statSync(join(dir,privateFile)).mode & 0o077,0)
  const der=run(openssl,['pkey','-in',privateFile,'-pubout','-outform','DER'])
  assert.equal(der.length,header.length+publicLength)
  assert.ok(der.subarray(0,header.length).equals(header))
  const key=der.subarray(header.length)
  // Exercise the offline publisher path with this temporary key only.
  const pin=publicPin(run(openssl,['pkey','-in',privateFile,'-pubout']).toString())
  const sample=Buffer.from('{"fixture":"disposable"}\n')
  const signed=signManifest(join(dir,privateFile),sample)
  assert.ok(pin.key.equals(key))
  assert.ok(verifySignature(pin,sample,signed))
  assert.ok(!verifySignature(pin,sample.subarray(0,-1),signed))
  const sign=(message:Buffer)=>{
    save('message',message)
    const bytes=run(openssl,['pkeyutl','-sign','-rawin','-inkey',privateFile,'-in','message'])
    assert.equal(bytes.length,signatureLength)
    return bytes
  }
  const sig=sign(transcript(key))
  function check(publicKey:Buffer,signature:Buffer,reject:boolean){
    const key=publicKey.toString('hex')
    save('quorum',JSON.stringify({keys:[key],threshold:1}))
    save('proof',JSON.stringify({key,signature:signature.toString('hex')}))
    const checked=run(cli,['verify','quorum','intent','proof'],reject)
    if (reject) rejected++
    else assert.equal(checked.toString(),'true')
  }
  check(key,sig,false)
  check(key,altered(sig,0),true)
  check(key,altered(sig,signatureLength-1),true)
  check(key,sig.subarray(1),true)
  check(key,Buffer.concat([Buffer.alloc(64),sig]),true)
  check(Buffer.concat([Buffer.alloc(32),key]),sig,true)
  check(rustKey,sig,true)
  check(key,sign(transcript(rustKey)),true)
  check(key,sign(altered(transcript(key),0)),true)
  save('intent',JSON.stringify({...intent,epoch:2}))
  check(key,sig,true)
  save('intent',JSON.stringify({...intent,profile:'zweb.intent/1'}))
  check(key,sig,true)
  console.log(JSON.stringify({version,suite:'ML-DSA-65',bidirectional:true,rejected,bytes:{
    publicKey:publicLength,signature:signatureLength,publicJson:pub.length,proofJson:proof.length,
    intentJson:Buffer.byteLength(wire),transcript:sent.length
  }}))
} finally {
  rmSync(dir,{recursive:true,force:true})
}
