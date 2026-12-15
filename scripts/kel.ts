#!/usr/bin/env bun
import {closeSync,constants,fstatSync,fsyncSync,mkdirSync,openSync,readFileSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {ed25519} from '@noble/curves/ed25519'
import {parseExport} from '../apps/verifier/index.ts'
import {create,rotate,verify,type Bundle} from '../packages/identity/index.ts'
import {lock,unlock} from '../packages/identity/kit.ts'
import {recover,split} from '../packages/identity/recovery.ts'
import {fetchBundle,resolve} from '../packages/identity/resolver.ts'

const usage=`bun run identity <command>
  create OUT [--pass-file FILE]
  resolve HISTORY [TRUSTED_HEAD]
  lookup DID TRUSTED_HEAD_OR_DASH MIRROR_URL [MIRROR_URL ...]
  rotate HISTORY SHARE1 SHARE2 OUT [--pass-file FILE]
  recover HISTORY SHARE1 SHARE2 OUT [--pass-file FILE]
  nonce
  prove HISTORY KEY AUDIENCE NONCE [--pass-file FILE]
  verify HISTORY PROOF AUDIENCE NONCE [TRUSTED_HEAD]
OUT must be a new directory. Separate the three shares immediately.
Passphrases come from a protected file or piped stdin. See docs/identity-cli.md.`

function check(ok:unknown,why:string):asserts ok {
  if(!ok)throw Error(why)
}
function read(path:string,secret=false,limit=2**22){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try {
    const info=fstatSync(fd)
    check(info.isFile() && info.size<=limit,'Expected a bounded regular file')
    if(secret)check(info.uid===process.getuid?.() && !(info.mode&0o077) && info.nlink===1,
      'Private file must belong to this user with no group or other access or additional links')
    const bytes=readFileSync(fd)
    try {
      check(bytes.length<=limit,'File too large')
      return new TextDecoder('utf-8',{fatal:true}).decode(bytes)
    }finally{bytes.fill(0)}
  }finally{closeSync(fd)}
}
function history(path:string,pin?:string){
  const bundle=parseExport(read(path))
  const state=verify(bundle,pin)
  return {bundle:bundle as Bundle,state}
}
async function passphrase(path?:string){
  check(path!==undefined || !process.stdin.isTTY,'Use --pass-file or pipe a passphrase from a trusted password manager')
  const input=path===undefined ? await Bun.stdin.text() : read(path,true,4096)
  const phrase=input.replace(/\r?\n$/,'')
  check(!/[\r\n\0]/.test(phrase) && Buffer.byteLength(phrase)<=4096,'Expected one passphrase line')
  return phrase
}
function write(out:string,name:string,value:unknown){
  const fd=openSync(join(out,name),'wx',0o600)
  try{
    writeFileSync(fd,JSON.stringify(value)+'\n')
    fsyncSync(fd)
  }finally{closeSync(fd)}
}
function random(){return crypto.getRandomValues(new Uint8Array(32))}
async function generate(out:string,phrase:string,prior?:{bundle:Bundle,shares:unknown[]}){
  const current=prior?recover(prior.bundle,prior.shares):random()
  const next=random()
  try{
    const bundle=prior?rotate(prior.bundle,current,next):create(current,next)
    const key=await lock(bundle,current,phrase)
    const shares=split(bundle,next)
    const {did,version,head}=verify(bundle)
    mkdirSync(out,{mode:0o700})
    // Write public history last. Do not publish anything if a write failed.
    write(out,'key.json',key)
    for(const share of shares)write(out,'share-'+share.index+'.json',share)
    write(out,'history.json',bundle)
    console.error('Separate the three shares now. Any two can take control of the identity.')
    return {did,version,head}
  }finally{current.fill(0);next.fill(0)}
}

const profile='web5.challenge/1'
function decode(value:unknown,n:number){
  check(typeof value==='string' && value.length===Math.ceil(n*4/3),'Invalid base64url value')
  const bytes=Buffer.from(value,'base64url')
  check(bytes.length===n && bytes.toString('base64url')===value,'Invalid base64url encoding')
  return bytes
}
function challenge(state:ReturnType<typeof verify>,audience:string,nonce:string){
  check(audience.length>0 && audience.length<=512 && audience.trim()===audience,'Expected an audience')
  decode(nonce,32)
  return Buffer.from(JSON.stringify([profile,state.did,state.head,audience,nonce]))
}
async function main([cmd,...args]:string[]){
  const hasPass=args.length>=2 && args.at(-2)==='--pass-file'
  const file=hasPass?args.splice(-2)[1]:undefined
  if(!cmd || cmd==='--help'){console.log(usage);return}
  if(!hasPass && cmd==='nonce' && !args.length){
    console.log(Buffer.from(random()).toString('base64url'))
    return
  }
  if(cmd==='create' && args.length===1)return generate(args[0],await passphrase(file))
  if((cmd==='rotate'||cmd==='recover') && args.length===4){
    const [path,a,b,out]=args
    const {bundle}=history(path)
    const shares=[a,b].map(p=>parseExport(read(p,true,8192)))
    return generate(out,await passphrase(file),{bundle,shares})
  }
  if(!hasPass && cmd==='resolve' && [1,2].includes(args.length)){
    const {did,version,head,next,document}=history(args[0],args[1]).state
    return {did,version,head,next,document,pinMatched:args.length===2,freshness:'unknown'}
  }
  if(!hasPass && cmd==='lookup' && args.length>=3 && args.length<=10){
    const [did,anchor,...urls]=args
    const pin=anchor==='-'?undefined:anchor
    // Only make requests to locations explicitly supplied by the operator.
    const replies=await Promise.allSettled(urls.map(url=>fetchBundle(url,did)))
    const candidates=replies.flatMap(r=>r.status==='fulfilled'?[r.value]:[])
    const result=resolve(did,candidates,pin)
    if(result.status!=='self-certified')throw Error('Resolution failed: '+result.status)
    const {document,version,head}=verify(result.bundle,pin)
    return {did,version,head,document,bundle:result.bundle,pinMatched:!!pin,
      freshness:'unknown',verifiedSources:candidates.length,failedSources:urls.length-candidates.length}
  }
  if(cmd==='prove' && args.length===4){
    const [path,key,audience,nonce]=args
    const {state,bundle}=history(path)
    const message=challenge(state,audience,nonce)
    const seed=await unlock(bundle,parseExport(read(key,true,8192)),await passphrase(file))
    try{
      return {profile,did:state.did,head:state.head,audience,nonce,
        signature:Buffer.from(ed25519.sign(message,seed)).toString('base64url')}
    }finally{seed.fill(0)}
  }
  if(!hasPass && cmd==='verify' && [4,5].includes(args.length)){
    const [path,proof,audience,nonce,pin]=args
    const {state}=history(path,pin)
    const message=challenge(state,audience,nonce)
    const p=parseExport(read(proof,false,8192)) as Record<string,unknown>
    check(p && Object.keys(p).length===6 && p.profile===profile && p.did===state.did &&
      p.head===state.head && p.audience===audience && p.nonce===nonce &&
      ed25519.verify(decode(p.signature,64),message,decode(state.keys.at(-1),32),{zip215:false}),
      'Challenge proof does not match')
    return {verified:true,did:state.did,head:state.head,pinMatched:pin!==undefined,freshness:'unknown'}
  }
  throw Error(usage)
}
if(import.meta.main){
  try {
    const result=await main(Bun.argv.slice(2))
    if(result)console.log(JSON.stringify(result))
  }catch(e){
    console.error(e instanceof Error && !(e instanceof SyntaxError)?e.message:'Invalid input')
    process.exitCode=1
  }
}
