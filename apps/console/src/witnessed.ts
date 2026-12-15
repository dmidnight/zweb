import {sha256,sha512_256} from '@noble/hashes/sha2'
import {bytesToHex,concatBytes} from '@noble/hashes/utils'

// The browser checks public file shape and the intended target before export.
// Signature verification and authorization always happen in Rust.
export type WitnessedBinding = {did:string, head:string, network:string, epoch:number, threshold:number}
export type WitnessedProof = {key:string, signature:string}
// Lengths are in hex characters. ML-DSA-65 uses 1,952 public and 3,309 signature bytes.
const publicHex=1952*2
const signatureHex=3309*2
const proofBytes=JSON.stringify({key:'',signature:''}).length+publicHex+signatureHex
type Fields = Record<string, unknown>
type Target = {
  action:'bind'|'approve'|'recover', userId:string, origin:string, digest:string,
  binding:WitnessedBinding
}

function record(value:unknown, fields:string):value is Fields{
  if(!value || typeof value!=='object' || Array.isArray(value))return false
  const names=fields.split(' ')
  return Object.keys(value).length===names.length && names.every(name=>Object.hasOwn(value,name))
}
function hex(value:unknown,length:number):value is string{
  return typeof value==='string' && value.length===length && /^[a-f0-9]+$/.test(value)
}
function publicKey(value:unknown):value is string{
  return hex(value,publicHex)&&!/^0+$/.test(value)
}
function validProof(value:unknown):value is WitnessedProof{
  return record(value,'key signature') && publicKey(value.key) && hex(value.signature,signatureHex)
}
function validQuorum(value:unknown):value is {keys:string[],threshold:number}{
  return record(value,'keys threshold') && Array.isArray(value.keys)
    && value.keys.length<=6 && new Set(value.keys).size===value.keys.length && value.keys.every(publicKey)
    && typeof value.threshold==='number' && Number.isInteger(value.threshold)
    && value.threshold>0 && value.threshold<=value.keys.length
}
function validIntent(value:unknown):value is {
  audience:string, body:Fields, challenge:string, epoch:number, expires:number,
  issued:number, network:string, operation:string, profile:string, purpose:string
}{
  return record(value,'audience body challenge epoch expires issued network operation profile purpose')
    && value.profile==='zweb.intent/2' && typeof value.network==='string' && /^[!-~]{1,256}$/.test(value.network)
    && typeof value.audience==='string' && typeof value.purpose==='string'
    && typeof value.epoch==='number' && Number.isSafeInteger(value.epoch) && value.epoch>=1
    && typeof value.issued==='number' && Number.isSafeInteger(value.issued) && value.issued>=0
    && typeof value.expires==='number' && Number.isSafeInteger(value.expires) && value.expires>value.issued
    && value.expires-value.issued<=600 && hex(value.challenge,64) && hex(value.operation,64)
}
function parse(text:string):unknown{
  let input:unknown
  try{input=JSON.parse(text)}catch{throw Error('Choose a public JSON file from zweb-authority.')}
  // These profiles only permit ASCII field names. Reject ambiguous and
  // duplicate keys before exporting or forwarding any signed data.
  const canonical=JSON.stringify(input,(_,v:unknown)=>v && typeof v==='object' && !Array.isArray(v)
    ?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a===b?0:a<b?-1:1)):v)
  if(canonical!==text)throw Error('Expected canonical JSON. Keep the original file unchanged.')
  return input
}
export async function readProofs(files:File[],threshold:number){
  if(!Number.isInteger(threshold)||threshold<1||files.length<threshold||files.length>6)
    throw Error('Select the required proof files together.')
  const proofs:WitnessedProof[]=[]
  for(const f of files){
    if(f.size<proofBytes || f.size>12000)throw Error('Choose only public proof files.')
    const p=parse((await f.text()).trimEnd())
    if(!validProof(p))throw Error('Expected a public ML-DSA-65 proof. Keep all private keys offline.')
    if(proofs.some(other=>other.key===p.key))throw Error('Each proof needs a different signing key.')
    proofs.push(p)
  }
  return proofs
}

async function head(intent:unknown){
  const bytes=new TextEncoder().encode(JSON.stringify(['zweb.identity.head/2',intent]))
  const hash=await crypto.subtle.digest('SHA-384',bytes)
  return Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('')
}
export async function readHistory(file:File,prior?:WitnessedBinding){
  if(file.size<proofBytes || file.size>1024*1024-2048)throw Error('Choose a public history that fits the wallet’s 1 MiB request limit.')
  const history=parse((await file.text()).trimEnd())
  if(!Array.isArray(history)||!history.length||history.length>128)
    throw Error('Choose the canonical history from zweb-authority.')
  let did='',network='',previous='',threshold=0
  for(const [index,ev] of history.entries()){
    if(!record(ev,'intent proofs')||!Array.isArray(ev.proofs)||!ev.proofs.length||ev.proofs.length>30
      ||!ev.proofs.every(validProof)||new Set(ev.proofs.map(p=>p.key)).size!==ev.proofs.length
      ||!validIntent(ev.intent))
      throw Error('Expected a witnessed public identity history.')
    const {body,epoch,purpose,audience}=ev.intent
    if(!record(body,'policy previous')||body.previous!==previous||!record(body.policy,'current recovery successor witnesses')
      ||!validQuorum(body.policy.current)||!validQuorum(body.policy.recovery)||!validQuorum(body.policy.witnesses)
      ||!hex(body.policy.successor,96)||epoch!==index+1)
      throw Error('Check the history sequence and policy. Retired identities cannot approve wallet actions.')
    threshold=body.policy.current.threshold
    previous=await head(ev.intent)
    if(!index){
      if(purpose!=='identity.incept'||audience!=='zweb.identity/2')throw Error('Missing identity inception.')
      did='did:zwebpq:'+previous
      network=ev.intent.network
    }else if(!['identity.rotate','identity.recover'].includes(purpose)||audience!==did||ev.intent.network!==network){
      throw Error('This history changes identity or network.')
    }
    if(prior && (did!==prior.did||prior.network!==network||(epoch===prior.epoch && previous!==prior.head)))
      throw Error('This history conflicts with the wallet’s current binding.')
  }
  if(prior && history.length!==prior.epoch+1)throw Error('Choose the history with exactly one new witnessed event.')
  return {history,binding:{did,head:previous,network,epoch:history.length,threshold},
    recovered:history.at(-1).intent.purpose==='identity.recover'}
}

export function reviewIntent(raw:unknown,target:Target){
  if(typeof raw!=='string'||raw.length>8192)throw Error('Missing or oversized approval request.')
  const value=parse(raw)
  if(!validIntent(value)||value.purpose!=='wallet.request'||value.audience!==target.origin
    ||!record(value.body,'action did digest head userId')||value.body.action!==target.action||value.body.userId!==target.userId
    ||typeof value.body.did!=='string'||!/^did:zwebpq:[a-f0-9]{96}$/.test(value.body.did)
    ||!hex(value.body.head,96)||typeof value.body.digest!=='string'||!/^(sha256:)?[a-f0-9]{64}$/.test(value.body.digest)
    ||value.body.digest!==target.digest)
    throw Error('This request does not match the wallet action. Stop and check the request.')
  const b=target.binding
  if(!b || value.body.did!==b.did||value.body.head!==b.head||value.network!==b.network||value.epoch!==b.epoch)
    throw Error('The approval does not match your witnessed identity. Reload and check its history.')
  if(value.expires*1000<=Date.now()||value.issued*1000>Date.now()+30000)
    throw Error('This request is outside its signing window. Check your clock and start again.')
  return {
    raw, audience:value.audience, did:value.body.did, head:value.body.head, epoch:value.epoch, network:value.network,
    threshold:b.threshold, expires:value.expires, digest:value.body.digest, action:target.action, userId:target.userId
  }
}

// Match both Rust locator routes and the validity window independently. A wallet
// request proof cannot be substituted for this public advertisement.
export function reviewLocator(raw:unknown,binding:WitnessedBinding){
  if(typeof raw!=='string'||raw.length>8192)throw Error('Missing or oversized public locator.')
  const v=parse(raw)
  const {network,did,head,epoch}=binding
  if(!validIntent(v)||v.purpose!=='discovery.announce'||v.audience!=='zweb.discovery'
    ||v.network!==network||v.epoch!==epoch||!record(v.body,'did head keys profile')
    ||v.body.profile!=='zweb.discovery.locator/2'||v.body.did!==did||v.body.head!==head
    ||v.expires-v.issued!==600||v.expires*1000<=Date.now()||v.issued*1000>Date.now()+30000)
    throw Error('Invalid publication request. Check your wallet identity and clock.')
  const bytes=(value:string)=>new TextEncoder().encode(value)
  const size=new Uint8Array(4)
  new DataView(size.buffer).setUint32(0,network.length)
  const routes=[
    bytesToHex(sha256(concatBytes(bytes('zweb.discovery.v1\0'),bytes(did)))),
    bytesToHex(sha512_256(concatBytes(bytes('zweb.discovery.v2\0'),size,bytes(network),bytes(did))))
  ]
  const operation=sha256(concatBytes(bytes('zweb.discovery.announce\0'),bytes(JSON.stringify(v.body))))
  const window=new Uint8Array(16)
  const view=new DataView(window.buffer)
  view.setBigUint64(0,BigInt(v.issued))
  view.setBigUint64(8,BigInt(v.expires))
  const challenge=sha256(concatBytes(bytes('zweb.discovery.window\0'),operation,window))
  if(JSON.stringify(v.body.keys)!==JSON.stringify(routes)||v.operation!==bytesToHex(operation)||v.challenge!==bytesToHex(challenge))
    throw Error('The locator routes or signing window do not match your identity.')
  return {...binding,raw,issued:v.issued,expires:v.expires,digest:v.operation,
    audience:v.audience,action:'publish' as const}
}
