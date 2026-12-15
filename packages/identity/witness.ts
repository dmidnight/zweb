// Detached Web5 checkpoint attestations, separate from KERI protocol receipts.
import {ed25519} from '@noble/curves/ed25519'
import {sha256} from '@noble/hashes/sha256'
import {verify, publicKey} from './index.ts'

const domain='web5.kel.checkpoint/1'
const utf8=new TextEncoder()
const encode=(v:Uint8Array)=>btoa(String.fromCharCode(...v)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
function check(condition:unknown,message:string):asserts condition {
  if(!condition) throw Error(message)
}
function bytes(v:unknown,size=32){
  check(typeof v==='string' && v.length===Math.ceil(size*4/3),'Invalid checkpoint encoding')
  const raw=Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  check(raw.length===size && encode(raw)===v,'Noncanonical checkpoint encoding')
  return raw
}
function exact(v:unknown,fields:string[]):asserts v is Record<string,unknown>{
  check(v && typeof v==='object' && !Array.isArray(v) && Object.keys(v).length===fields.length &&
    fields.every(k=>Object.hasOwn(v,k)),'Unexpected checkpoint fields')
}
function policy(keys:unknown){
  check(Array.isArray(keys) && keys.length===4 && new Set(keys).size===4,'Pin four distinct witnesses')
  return keys.map((key:unknown)=>{
    const point=ed25519.Point.fromBytes(bytes(key),false)
    check(!point.isSmallOrder() && point.isTorsionFree(),'Invalid witness key')
    return encode(point.toBytes())
  })
}
export function challenge(bundle:unknown,keys:string[]){
  const {did,version,head}=verify(bundle)
  return {profile:domain,did,version,head,keys:policy(keys).sort(),nonce:encode(crypto.getRandomValues(new Uint8Array(32))),issued:Date.now()}
}
export function validateRequest(bundle:unknown,request:unknown){
  const {did,version,head}=verify(bundle)
  exact(request,['profile','did','version','head','keys','nonce','issued'])
  const {nonce,issued}=request
  const keys=policy(request.keys)
  check(request.profile===domain && request.did===did && request.version===version && request.head===head &&
    keys.every((key,i)=>!i || key>keys[i-1]),'Checkpoint request mismatch')
  bytes(nonce)
  const now=Date.now()
  check(typeof issued==='number' && Number.isSafeInteger(issued) && issued<=now && now-issued<300_000,'Expired or future challenge')
  const id=encode(sha256(utf8.encode(JSON.stringify([domain,did,version,head,keys,nonce,issued]))))
  return {did,version,head,id,keys}
}
function message(id:string,witness:string){
  return utf8.encode(JSON.stringify([domain,'receipt',id,witness]))
}
// Call only after durably accepting the verified history in the witness log.
export function signCheckpoint(bundle:unknown,request:unknown,seed:Uint8Array){
  const {keys,id}=validateRequest(bundle,request)
  const witness=publicKey(seed)
  check(keys.includes(witness),'Unpinned witness')
  return {profile:domain,id,witness,sig:encode(ed25519.sign(message(id,witness),seed))}
}
// expected is local verifier state. Never take a policy or nonce from the presenter.
export function verifyReceipts(bundle:unknown,expected:unknown,receipts:unknown[]){
  const {did,version,head,id,keys}=validateRequest(bundle,expected)
  check(Array.isArray(receipts) && receipts.length>=3 && receipts.length<=4,'Three independent receipts required')
  const witnesses=new Set<string>()
  for(const receipt of receipts){
    exact(receipt,['profile','id','witness','sig'])
    const {witness,sig}=receipt
    check(receipt.profile===domain && receipt.id===id && typeof witness==='string' &&
      keys.includes(witness) && !witnesses.has(witness),'Duplicate, unrelated or untrusted witness')
    check(ed25519.verify(bytes(sig,64),message(id,witness),bytes(witness),{zip215:false}),'Invalid checkpoint signature')
    witnesses.add(witness)
  }
  return {did,head,version,witnesses:[...witnesses],status:'witnessed' as const}
}
