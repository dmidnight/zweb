// KERI v1 JSON, one transferable Ed25519 key, SHA2-256 SAIDs, detached signatures.
// The envelope is a wallet transport profile. Only the exact KERI event bytes are signed.
import {ed25519} from '@noble/curves/ed25519'
import {sha256} from '@noble/hashes/sha256'

type Entry = {raw:string, sig:string}
export type Bundle = {profile:'web5.kel/1', did:string, events:Entry[]}

const profile='web5.kel/1'
const dummy='#'.repeat(44)
const utf8=new TextEncoder()
function check(ok:unknown, message:string):asserts ok {
  if(!ok)throw Error(message)
}
function fields(value:unknown,names:string[]):asserts value is Record<string,unknown> {
  check(typeof value==='object' && value!==null && !Array.isArray(value) &&
    Object.keys(value).length===names.length && names.every(k=>Object.hasOwn(value,k)), 'Invalid KEL fields')
}
function b64(bytes:Uint8Array){
  return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(value:unknown,size:number){
  check(typeof value==='string' && value.length===Math.ceil(size*4/3) &&
    /^[A-Za-z0-9_-]+$/.test(value),'Invalid base64url length or alphabet')
  const bytes=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  check(b64(bytes)===value,'Noncanonical base64url')
  return bytes
}
// CESR replaces the first six pad bits of a left-padded 32-byte value.
function qualify(code:'D'|'I',bytes:Uint8Array){
  return code+b64(Uint8Array.of(0,...bytes)).slice(1)
}
function unqualify(code:'D'|'I',value:unknown){
  check(typeof value==='string' && value.length===44 && value[0]===code,'Unexpected CESR code')
  const bytes=decode('A'+value.slice(1),33)
  check(bytes[0]===0,'Invalid CESR pad bits')
  return bytes.slice(1)
}
function digest(text:string){return qualify('I',sha256(utf8.encode(text)))}
function key(seed:Uint8Array){
  check(seed instanceof Uint8Array && seed.length===32,'Expected a 32-byte Ed25519 seed')
  return ed25519.getPublicKey(seed)
}
export function publicKey(seed:Uint8Array):string {return b64(key(seed))}
export function commitment(seed:Uint8Array):string {return digest(qualify('D',key(seed)))}

function event(index:number,aid:string,prior:string,current:string,next:string) {
  const v='KERI10JSON000000_'
  const s=index.toString(16)
  const keys={kt:'1',k:[current],nt:'1',n:[next],bt:'0'}
  const body=index===0
    ?{v,t:'icp',d:dummy,i:dummy,s,...keys,b:[],c:[],a:[]}
    :{v,t:'rot',d:dummy,i:aid,s,p:prior,...keys,br:[],ba:[],a:[]}
  // Every field is ASCII. The fixed-width version includes the full event size.
  body.v='KERI10JSON'+JSON.stringify(body).length.toString(16).padStart(6,'0')+'_'
  body.d=digest(JSON.stringify(body))
  if(index===0)body.i=body.d
  return {raw:JSON.stringify(body),head:body.d}
}

function checkPoint(bytes:Uint8Array){
  const point=ed25519.Point.fromBytes(bytes,false)
  check(!point.isSmallOrder() && point.isTorsionFree(),'Expected a prime-order Ed25519 point')
}

export function verify(bundle:unknown,trustedHead?:string) {
  fields(bundle,['profile','did','events'])
  const {did,events}=bundle
  check(bundle.profile===profile && typeof did==='string' && did.length===53 &&
    Array.isArray(events) && events.length>=1 && events.length<=1024,'Invalid identity bundle')
  const aid=did.slice('did:keri:'.length)
  unqualify('I',aid)
  const keys:string[]=[]
  const seen=new Set<string>()
  let head='',next='',current='',matched=trustedHead===undefined
  for(let i=0;i<events.length;i++){
    const entry:unknown=events[i]
    fields(entry,['raw','sig'])
    const {raw,sig}=entry
    check(typeof raw==='string' && raw.length<=1024,'Invalid KERI event size')
    const body:unknown=JSON.parse(raw)
    check(body && typeof body==='object' && 'k' in body && 'n' in body &&
      Array.isArray(body.k) && Array.isArray(body.n),'Missing KERI keys')
    current=body.k[0]
    const pub=unqualify('D',current)
    const opening=digest(current)
    check(i===0 || opening===next,'Next key commitment mismatch')
    check(!seen.has(opening),'Cannot reuse a signing key')
    seen.add(opening)
    next=body.n[0]
    unqualify('I',next)
    check(!seen.has(next),'Cannot commit to a used signing key')
    const expected=event(i,aid,head,current,next)
    check(raw===expected.raw,'Noncanonical or inconsistent KERI event')
    if(!i)check(did==='did:keri:'+expected.head,'DID does not match inception')
    const signature=decode(sig,64)
    checkPoint(pub)
    checkPoint(signature.subarray(0,32))
    check(ed25519.verify(signature,utf8.encode(raw),pub,{zip215:false}),'Invalid event signature')
    keys.push(b64(pub))
    head=expected.head
    if(head===trustedHead)matched=true
  }
  check(matched,'Missing trusted head. Possible rollback or conflicting history.')
  const kid=did+'#'+current
  const publicKeyJwk={kty:'OKP',crv:'Ed25519',x:keys[keys.length-1]}
  const document={
    '@context':['https://www.w3.org/ns/did/v1','https://w3id.org/security/suites/jws-2020/v1'],
    id:did,verificationMethod:[{id:kid,type:'JsonWebKey2020',controller:did,publicKeyJwk}],
    authentication:[kid],assertionMethod:[kid]
  }
  return {did,version:events.length,head,document,keys,next}
}

function sign(raw:string,seed:Uint8Array):Entry {
  return {raw,sig:b64(ed25519.sign(utf8.encode(raw),seed))}
}
export function create(currentSeed:Uint8Array,nextSeed:Uint8Array):Bundle {
  const current=qualify('D',key(currentSeed))
  const next=commitment(nextSeed)
  check(next!==digest(current),'Use a distinct next signing key')
  const {raw,head}=event(0,'','',current,next)
  return {profile,did:'did:keri:'+head,events:[sign(raw,currentSeed)]}
}
export function rotate(bundle:Bundle,committedSeed:Uint8Array,newNextSeed:Uint8Array):Bundle {
  const {did,head,next,version,keys}=verify(bundle)
  check(version<1024,'Key history limit reached')
  check(commitment(committedSeed)===next,'Next key commitment mismatch')
  const future=publicKey(newNextSeed)
  check(future!==publicKey(committedSeed) && !keys.includes(future),'Use a distinct next signing key')
  const {raw}=event(version,did.slice(9),head,qualify('D',key(committedSeed)),commitment(newNextSeed))
  return {profile,did,events:[...bundle.events.map(({raw,sig})=>({raw,sig})),sign(raw,committedSeed)]}
}
