// Zweb single-controller history. The signature covers the exact native event
// bytes. The stable identifier commits to both the first and next key.
import {pub,sign as signBytes,verify as verifyBytes,type PublicKey} from '../pq/index.ts'
import {sha256} from '@noble/hashes/sha256'

const profile='zweb.solo/1'
const prefix='did:zweb:solo:'
const historyLimit=128
type Entry = {raw:string, sig:string}
export type Bundle = {profile:typeof profile, did:string, events:Entry[]}

const dummy='#'.repeat(44)
const utf8=new TextEncoder()
function check(ok:unknown, message:string):asserts ok {
  if(!ok)throw Error(message)
}
function fields(value:unknown,names:string[]):asserts value is Record<string,unknown> {
  check(typeof value==='object' && value!==null && !Array.isArray(value) &&
    Object.keys(value).length===names.length && names.every(k=>Object.hasOwn(value,k)), 'Invalid identity fields')
}
function b64(bytes:Uint8Array){
  return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(value:unknown,size:number){
  check(typeof value==='string' && value.length===Math.ceil(size*4/3) &&
    /^[A-Za-z0-9_-]+$/.test(value),'Invalid base64url length or alphabet')
  const bytes=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  check(bytes.length===size && b64(bytes)===value,'Noncanonical base64url')
  return bytes
}
// Encode a 256-bit digest with two leading zero bits after the I prefix.
function digest(text:string){
  return 'I'+b64(Uint8Array.of(0,...sha256(utf8.encode(text)))).slice(1)
}
function checkDigest(value:unknown):asserts value is string {
  check(typeof value==='string' && /^I[A-P][A-Za-z0-9_-]{42}$/.test(value),'Invalid identity digest')
}
function keyId(encoded:string){return digest('zweb.solo.key/1:'+encoded)}
export function publicKey(seed:Uint8Array):string {return b64(pub(seed))}
export function commitment(seed:Uint8Array):string {return keyId(publicKey(seed))}

function event(index:number,aid:string,prior:string,current:string,next:string) {
  const s=index.toString(16)
  const keys={kt:'1',k:[current],nt:'1',n:[next],bt:'0'}
  const body=index===0
    ?{v:profile,t:'icp',d:dummy,i:dummy,s,...keys,b:[],c:[],a:[]}
    :{v:profile,t:'rot',d:dummy,i:aid,s,p:prior,...keys,br:[],ba:[],a:[]}
  body.d=digest(JSON.stringify(body))
  if(index===0)body.i=body.d
  return {raw:JSON.stringify(body),head:body.d}
}

export function verify(bundle:unknown,trustedHead?:string) {
  fields(bundle,['profile','did','events'])
  const {did,events}=bundle
  check(bundle.profile===profile && typeof did==='string' && did.startsWith(prefix) &&
    Array.isArray(events) && events.length>=1 && events.length<=historyLimit,'Invalid identity bundle')
  const aid=did.slice(prefix.length)
  checkDigest(aid)
  const keys:string[]=[]
  const seen=new Set<string>()
  let head='',next='',current='',matched=trustedHead===undefined
  for(let i=0;i<events.length;i++){
    const entry:unknown=events[i]
    fields(entry,['raw','sig'])
    const {raw,sig}=entry
    check(typeof raw==='string' && raw.length<=4096,'Invalid identity event size')
    const body:unknown=JSON.parse(raw)
    check(body && typeof body==='object' && 'k' in body && 'n' in body &&
      Array.isArray(body.k) && Array.isArray(body.n),'Missing identity keys')
    current=body.k[0]
    const rawKey=decode(current,1952)
    check(rawKey.some(Boolean),'Invalid ML-DSA-65 public key')
    const opening=keyId(current)
    check(i===0 || opening===next,'Next key commitment mismatch')
    check(!seen.has(opening),'Cannot reuse a signing key')
    seen.add(opening)
    next=body.n[0]
    checkDigest(next)
    check(!seen.has(next),'Cannot commit to a used signing key')
    const expected=event(i,aid,head,current,next)
    check(raw===expected.raw,'Noncanonical or inconsistent identity event')
    if(!i)check(did===prefix+expected.head,'DID does not match inception')
    check(verifyBytes(rawKey,utf8.encode(raw),decode(sig,3309)),'Invalid event signature')
    keys.push(current)
    head=expected.head
    if(head===trustedHead)matched=true
  }
  check(matched,'Missing trusted head. Possible rollback or conflicting history.')
  const kid=did+'#'+keyId(current)
  const publicKeyJwk:PublicKey={kty:'AKP',alg:'ML-DSA-65',pub:current}
  const document={
    '@context':['https://www.w3.org/ns/did/v1','https://w3id.org/security/suites/jws-2020/v1'],
    id:did,verificationMethod:[{id:kid,type:'JsonWebKey2020',controller:did,publicKeyJwk}],
    authentication:[kid],assertionMethod:[kid]
  }
  return {did,version:events.length,head,document,keys,next}
}

function sign(raw:string,seed:Uint8Array):Entry {
  return {raw,sig:b64(signBytes(seed,utf8.encode(raw)))}
}
export function create(currentSeed:Uint8Array,nextSeed:Uint8Array):Bundle {
  const current=publicKey(currentSeed)
  const next=commitment(nextSeed)
  check(next!==keyId(current),'Use a distinct next signing key')
  const {raw,head}=event(0,'','',current,next)
  return {profile,did:prefix+head,events:[sign(raw,currentSeed)]}
}
export function rotate(bundle:Bundle,committedSeed:Uint8Array,newNextSeed:Uint8Array):Bundle {
  const {did,head,next,version,keys}=verify(bundle)
  check(version<historyLimit,'Key history limit reached')
  const current=publicKey(committedSeed)
  check(keyId(current)===next,'Next key commitment mismatch')
  const future=publicKey(newNextSeed)
  check(future!==current && !keys.includes(future),'Use a distinct next signing key')
  const {raw}=event(version,did.slice(prefix.length),head,current,keyId(future))
  return {profile,did,events:[...bundle.events.map(({raw,sig})=>({raw,sig})),sign(raw,committedSeed)]}
}
