// bun --no-env-file scripts/pq-interop.ts
// Requires the release zweb-authority binary and OpenSSL >= 3.5 on PATH.
// Each implementation generates its own keys. Only public material crosses.
import assert from 'node:assert/strict'
import {mkdtempSync, rmSync, statSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'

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

// RFC 8410 and RFC 9881 SubjectPublicKeyInfo encodings, absent parameters.
const suites=[
  {name:'Ed25519',header:'302a300506032b6570032100',key:32,sig:64},
  {name:'ML-DSA-65',header:'308207b2300b0609608648016503040312038207a100',key:1952,sig:3309}
]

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
    profile:'zweb.intent/1',purpose
  }
  const wire=JSON.stringify(intent)
  save('intent',wire)
  const transcript=(key:Buffer)=>Buffer.concat([
    Buffer.from('zweb.hybrid.ed25519.ml-dsa-65/1\0'),key,field(purpose),field(intent.profile),field(wire)
  ])

  // Zweb signs. OpenSSL must accept both exact component signatures and
  // explicitly reject a changed transcript for each component independently.
  const pub=run(cli,['keygen','rust.key'])
  const rustKey=Buffer.from(JSON.parse(pub.toString()) as string,'hex')
  const proof=run(cli,['sign','rust.key','intent'])
  const result=JSON.parse(proof.toString()) as {key:string,signature:string}
  assert.equal(result.key,rustKey.toString('hex'))
  const rustSig=Buffer.from(result.signature,'hex')
  const sent=transcript(rustKey)
  save('message',sent)
  save('tampered',altered(sent,sent.length-1))
  let k=0,s=0
  const publicParts:Buffer[]=[]
  for (const suite of suites) {
    const header=Buffer.from(suite.header,'hex')
    save('public.der',Buffer.concat([header,rustKey.subarray(k,k+suite.key)]))
    save('signature',rustSig.subarray(s,s+suite.sig))
    const verify=['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey','public.der','-sigfile','signature','-in']
    run(openssl,[...verify,'message'])
    assert.match(run(openssl,[...verify,'tampered'],true).toString(),/Signature Verification Failure/i)
    k+=suite.key
    s+=suite.sig
    const key=suite.name+'.pem'
    run(openssl,['genpkey','-algorithm',suite.name,'-out',key])
    assert.equal(statSync(join(dir,key)).mode & 0o077,0)
    const der=run(openssl,['pkey','-in',key,'-pubout','-outform','DER'])
    assert.equal(der.length,header.length+suite.key)
    assert.ok(der.subarray(0,header.length).equals(header))
    publicParts.push(der.subarray(header.length))
  }
  assert.equal(rustKey.length,k)
  assert.equal(rustSig.length,s)

  // OpenSSL signs independently. Zweb must verify the combined proof, reject
  // every partial or modified proof and bind both halves to the same pair.
  const key=Buffer.concat(publicParts)
  save('message',transcript(key))
  const sig=Buffer.concat(suites.map(suite=>{
    const part=run(openssl,['pkeyutl','-sign','-rawin','-inkey',suite.name+'.pem','-in','message'])
    assert.equal(part.length,suite.sig)
    return part
  }))
  function check(pair:Buffer,signature:Buffer,reject:boolean){
    const key=pair.toString('hex')
    save('quorum',JSON.stringify({keys:[key],threshold:1}))
    save('proof',JSON.stringify({key,signature:signature.toString('hex')}))
    const checked=run(cli,['verify','quorum','intent','proof'],reject)
    if (!reject) assert.equal(checked.toString(),'true')
  }
  check(key,sig,false)
  check(key,altered(sig,0),true)
  check(key,altered(sig,64),true)
  check(key,sig.subarray(0,64),true)
  check(key,sig.subarray(64),true)
  check(Buffer.concat([rustKey.subarray(0,32),key.subarray(32)]),
    Buffer.concat([rustSig.subarray(0,64),sig.subarray(64)]),true)
  save('intent',JSON.stringify({...intent,epoch:2}))
  check(key,sig,true)
  console.log(JSON.stringify({version,bidirectional:true,rejected:8,bytes:{
    publicKey:k,signature:s,publicJson:pub.length,proofJson:proof.length,
    intentJson:Buffer.byteLength(wire),transcript:sent.length
  }}))
} finally {
  rmSync(dir,{recursive:true,force:true})
}
