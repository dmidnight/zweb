// Trust anchors and action bindings must come from the relying application.
// Neither a DHT advertisement nor a credential supplies its own trust policy.
import { validKey, verifyJwk, type PublicKey } from '../pq/index.ts'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'

type Obj = Record<string,unknown>
export type IssuerKey = PublicKey & {kid:string,use:'sig'}
export type Issuer = {origin:string,realm:string,key:IssuerKey}
export type Beneficiary = {id:string,receiver:string}
export type Filter = Issuer & {beneficiary?:Beneficiary,credentialType:string,maxAmount:string,ageIssuer?:string}
export type Offer = Issuer & {
  beneficiary?:Beneficiary,id:string,organization:string,title:string,description:string,credentialType:string,amount:string,
  createdAt:string,expiresAt:string,status:'active',ageIssuer?:string,ratingCount:number,ratingSum:number,signature:string
}
export type Discovery = {node:string,token:string}
export type Transport = (url:string,options:RequestInit)=>Promise<Response>
const utf8 = new TextEncoder()
// Match the node's 256 local listings, 128 remote results and 16 KiB per
// signed listing. The JSON envelope and optional warning fit within 1 KiB.
const catalogRows=256,discoveryRows=catalogRows+128,offerBytes=16*1024
const responseBytes=(rows:number)=>rows*(offerBytes+1)+1024
const object = (v:unknown):v is Obj=>typeof v==='object'&&v!==null&&!Array.isArray(v)
const text = (v:unknown):v is string=>typeof v==='string'&&v.trim().length>0
const price = (v:unknown):v is string=>typeof v==='string'&&/^(0|[1-9]\d{0,15})$/.test(v)&&BigInt(v)<=2100000000000000n
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(v)
const clean=(v:unknown,max:number)=>text(v)&&v===v.trim()&&[...v].length<=max&&!/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(v)
const kind = (v:unknown):v is string=>typeof v==='string'&&/^[A-Z][A-Za-z0-9]{2,63}$/.test(v)&&
  !['VerifiableCredential','PasskeyEnrollmentCredential','ActiveEnrollmentCredential','MarketStatus'].includes(v)
function check(ok:unknown, reason:string):asserts ok { if(!ok) throw Error(reason) }
function date(value:unknown) {
  check(text(value)&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value,'Invalid UTC time')
  return Date.parse(value)
}
function encode(v:Uint8Array) {
  let raw=''
  for(const b of v) raw+=String.fromCharCode(b)
  return btoa(raw).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
}
function decode(v:unknown) {
  check(text(v)&&v.length<=65536&&/^[A-Za-z0-9_-]+$/.test(v),'Invalid base64url')
  const data=Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  check(encode(data)===v,'Invalid base64url')
  return data
}
function canonical(value:unknown):unknown {
  if(Array.isArray(value)) return value.map(canonical)
  return object(value)?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value
}
function bytes(value:unknown){return utf8.encode(JSON.stringify(canonical(value)))}
function endpoint(origin:string,local=false) {
  const parsed=new URL(origin)
  const loopback=['127.0.0.1','localhost','[::1]'].includes(parsed.hostname)
  check(origin===parsed.origin&&(local?loopback:parsed.protocol==='https:'||loopback)&&
    ['https:','http:'].includes(parsed.protocol),'Invalid pinned origin')
}
export function validIssuerKey(origin:string,key:unknown):key is IssuerKey {
  if(typeof origin!=='string'||origin.length>512)return false
  try { endpoint(origin) } catch { return false }
  // RFC 9964 §6 computes the thumbprint from these three public members.
  return object(key)&&validKey(key)&&Object.keys(key).length===5&&
    Object.hasOwn(key,'use')&&key.use==='sig'&&Object.hasOwn(key,'kid')&&
    key.kid===origin+'/api/dcx/jwks#'+encode(sha256(bytes({alg:key.alg,kty:key.kty,pub:key.pub})))
}
function trusted(policy:Issuer) {
  endpoint(policy.origin)
  check(clean(policy.realm,256)&&validIssuerKey(policy.origin,policy.key),'Untrusted issuer')
}
function verify(key:IssuerKey, message:Uint8Array, signature:unknown) {
  check(typeof signature==='string'&&verifyJwk(key,message,signature),'Invalid ML-DSA-65 signature')
}
function agePolicy(p:Filter|Capability) {
  const age=/^AgeAtLeast(18|21|25|65)$/.exec(p.credentialType)
  if(age) {
    check(text(p.ageIssuer)&&/^sha256:[a-f0-9]{64}$/.test(p.ageIssuer),'Missing age issuer pin')
    return Number(age[1])
  }
  check(!p.credentialType.startsWith('AgeAtLeast')&&p.ageIssuer===undefined,'Invalid age policy')
  return null
}
function validPin(v:unknown):v is Beneficiary {
  return object(v)&&Object.keys(v).length===2&&uuid(v.id)&&
    typeof v.receiver==='string'&&/^[0-9a-f]{64}$/.test(v.receiver)
}
function pinned(v:unknown,expected:Beneficiary|undefined) {
  if(expected===undefined)return v===undefined
  return validPin(expected)&&validPin(v)&&v.id===expected.id&&v.receiver===expected.receiver
}
function filter(f:Filter){
  trusted(f)
  check(kind(f.credentialType)&&price(f.maxAmount),'Invalid filter')
  check(f.maxAmount==='0'?f.beneficiary===undefined:validPin(f.beneficiary),'Invalid beneficiary policy')
  agePolicy(f)
}
export function verifyOffer(value:unknown,f:Filter):Offer {
  filter(f)
  check(object(value),'Invalid offer')
  const {signature,...doc}=value
  check(doc.status==='active'&&doc.origin===f.origin&&doc.realm===f.realm&&doc.credentialType===f.credentialType&&
    doc.ageIssuer===f.ageIssuer&&Object.keys(doc).length===14+Number(!!f.ageIssuer)+Number(!!f.beneficiary)&&
    (doc.amount!=='0')===Boolean(f.beneficiary)&&pinned(doc.beneficiary,f.beneficiary)&&
    uuid(doc.id)&&clean(doc.organization,256)&&clean(doc.title,100)&&clean(doc.description,600)&&
    price(doc.amount)&&BigInt(doc.amount)<=BigInt(f.maxAmount)&&
    Number.isSafeInteger(doc.ratingCount)&&Number.isSafeInteger(doc.ratingSum)&&
    Number(doc.ratingCount)>=0&&Number(doc.ratingCount)<=1000000&&Number(doc.ratingSum)>=Number(doc.ratingCount)&&
    Number(doc.ratingSum)<=5*Number(doc.ratingCount)&&
    date(doc.expiresAt)-date(doc.createdAt)===30*86400000&&date(doc.createdAt)<=Date.now()&&date(doc.expiresAt)>Date.now()&&
    validIssuerKey(f.origin,doc.key)&&doc.key.pub===f.key.pub,'Offer outside policy')
  check(bytes(value).length<=offerBytes,'Oversize offer')
  verify(f.key,bytes(doc),signature)
  return structuredClone(value) as Offer
}
async function read(send:Transport,url:string,maxBytes:number,options:RequestInit={}) {
  const response=await send(url,{...options,cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(20000)})
  check(response.status===200&&response.body&&!response.redirected,'Marketplace service unavailable')
  const reader=response.body.getReader()
  const decoder=new TextDecoder('utf-8',{fatal:true})
  let size=0,data=''
  try {
    for(;;) {
      const {done,value}=await reader.read()
      if(done)break
      size+=value.length
      check(size<=maxBytes,'Oversize response')
      data+=decoder.decode(value,{stream:true})
    }
  } finally {await reader.cancel()}
  const result:unknown=JSON.parse(data+decoder.decode())
  check(object(result),'Invalid marketplace response')
  return result
}
function matching(doc:Obj,f:Filter,maxRows:number) {
  check(Array.isArray(doc.offers)&&doc.offers.length<=maxRows,'Invalid catalog')
  const results=new Map<string,Offer>()
  for(const row of doc.offers) {
    let offer:Offer
    try { offer=verifyOffer(row,f) } catch {continue}
    results.set(offer.id,offer)
  }
  return results
}
// Never follow an advertisement. Only contact the independently configured origin.
export async function catalog(policy:Filter,send:Transport=fetch) {
  const f=structuredClone(policy)
  filter(f)
  const doc=await read(send,f.origin+'/api/market/catalog',responseBytes(catalogRows))
  return [...matching(doc,f,catalogRows).values()]
}
export async function discover({node,token}:Discovery,policy:Filter,send:Transport=fetch) {
  const f=structuredClone(policy)
  filter(f)
  endpoint(node,true)
  check(text(token)&&token.length>=32&&!/[\s\p{Cc}]/u.test(token),'Invalid discovery token')
  const doc=await read(send,node+'/api/market/discover',responseBytes(discoveryRows),{method:'POST',
    headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},
    body:JSON.stringify({credentialType:f.credentialType})})
  const hits=matching(doc,f,discoveryRows)
  // Use fresh issuer data for statistics. Never rank on an unconfirmed DHT result.
  const confirmed=hits.size?(await catalog(f,send)).filter(offer=>{
    const hit=hits.get(offer.id)
    return hit&&hit.amount===offer.amount&&hit.title===offer.title&&hit.description===offer.description&&
      hit.organization===offer.organization&&hit.createdAt===offer.createdAt&&hit.expiresAt===offer.expiresAt
  }):[]
  return {offers:confirmed,incomplete:Boolean(doc.warning)}
}

export type Capability = Issuer & {
  credentialType:string,offerId:string,subject:string,maxAgeSeconds:number,
  beneficiary?:Beneficiary,agent:string,action:string,resource:string,commitment?:string,ageIssuer?:string
  // If the issuer rotated, independently pin the current status key.
  statusKey?:IssuerKey
}
export type Grant = Pick<Capability,'subject'|'agent'|'action'|'resource'> & {expiresAt:string,revoked:boolean}
export type ResolveGrant = (binding:Readonly<Pick<Grant,'subject'|'agent'|'action'|'resource'>>)=>Promise<Grant|null>
function parsePart(part:string):Obj {
  const value:unknown=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(part)))
  check(object(value)&&encode(bytes(value))===part,'Invalid JWT')
  return value
}
// Verify evidence AND live, separately delegated authority. Invoke per action.
// ResolveGrant belongs to the trusted host, never a credential presenter.
export async function authorize(jwt:string,policy:Capability,resolveGrant:ResolveGrant,send:Transport=fetch) {
  const p=structuredClone(policy)
  trusted(p)
  const statusKey=p.statusKey===undefined?p.key:p.statusKey
  check(validIssuerKey(p.origin,statusKey),'Untrusted status key')
  check(kind(p.credentialType)&&[p.agent,p.action,p.resource,p.subject,p.offerId].every(text)&&
    Number.isSafeInteger(p.maxAgeSeconds)&&p.maxAgeSeconds>0&&p.maxAgeSeconds<=31536000,'Invalid capability policy')
  check(text(jwt)&&jwt.length<=65536,'Invalid JWT')
  const [header,body,signature,...rest]=jwt.split('.')
  check(rest.length===0,'Invalid JWT')
  const h=parsePart(header)
  check(Object.keys(h).length===3&&h.alg==='ML-DSA-65'&&h.typ==='vc+jwt'&&h.kid===p.key.kid,'Wrong JWT header')
  verify(p.key,utf8.encode(header+'.'+body),signature)
  const claims=parsePart(body),subject=claims.credentialSubject,status=claims.credentialStatus
  check(claims.issuer===p.origin&&Array.isArray(claims.type)&&claims.type.length===2&&
    claims.type[0]==='VerifiableCredential'&&claims.type[1]===p.credentialType&&
    object(subject)&&subject.id===p.subject&&subject.realm===p.realm&&subject.offerId===p.offerId&&
    text(claims.id)&&claims.id.startsWith('urn:uuid:')&&uuid(claims.id.slice(9)),'Wrong issuer, subject or offer')
  check(pinned(subject.beneficiary,p.beneficiary),'Missing or mismatched beneficiary')
  const id=claims.id.slice(9),url=p.origin+'/api/market/status/'+id
  check(object(status)&&status.id===url&&status.type==='MarketStatus','Invalid revocation source')
  const issued=date(claims.validFrom),expires=date(claims.validUntil)
  let observed=issued
  const age=agePolicy(p)
  if(age!==null) {
    const proof=subject.evidence
    check(p.commitment===undefined&&object(proof)&&Object.keys(proof).length===4&&
      proof.method==='zweb.age.cl.v1'&&proof.age===age&&proof.issuerPin===p.ageIssuer,'Missing or mismatched age evidence')
    observed=date(proof.verifiedAt)
  } else if(['EmailReceipt','SmsReceipt','PostalReceipt','WhatsAppReceipt'].includes(p.credentialType)) {
    const proof=subject.evidence
    check(object(proof)&&proof.channel===p.credentialType&&text(proof.commitment)&&
      text(p.commitment)&&proof.commitment===p.commitment,'Missing or mismatched receipt')
    observed=date(proof.verifiedAt)
  } else check(p.commitment===undefined,'Unsupported receipt')
  const until=Math.min(expires,observed+p.maxAgeSeconds*1000)
  check(observed<=issued&&issued<=Date.now()&&Date.now()<until,'Stale credential')
  const nonce=encode(crypto.getRandomValues(new Uint8Array(32)))
  const live=await read(send,url,16*1024,{headers:{'X-Zweb-Nonce':nonce}})
  const expected={profile:'zweb.credential-status/1',kind:'MarketStatus',issuer:p.origin,id,nonce,kid:statusKey.kid,revoked:false}
  check(Object.keys(live).length===8&&Object.entries(expected).every(([name,value])=>live[name]===value)&&
    typeof live.signature==='string'&&verifyJwk(statusKey,bytes(expected),live.signature),'Credential revoked or unknown')
  check(Date.now()<until,'Stale credential')
  const {subject:holder,agent,action,resource}=p
  const grant=await resolveGrant(Object.freeze({subject:holder,agent,action,resource}))
  check(grant&&grant.subject===holder&&grant.agent===agent&&grant.action===action&&grant.resource===resource&&
    grant.revoked===false&&date(grant.expiresAt)>Date.now()&&Date.now()<until,'Missing or expired delegation')
  return {id,subject:holder,agent,action,resource}
}

// Compute using the exact destination authorized for this action, with holder consent.
export function receiptCommitment(channel:string,address:string,opening:string) {
  check(['EmailReceipt','SmsReceipt','WhatsAppReceipt','PostalReceipt'].includes(channel)&&
    text(address)&&decode(opening).length===32,'Invalid receipt input')
  return 'sha256:'+bytesToHex(sha256(bytes(['zweb.contact.v1',channel,address,opening])))
}
