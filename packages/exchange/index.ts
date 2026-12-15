// Local DCX exercise. Public deterministic fixture keys intentionally convey NO
// real trust. Never substitute user input for the fixed principals or claims.
import { sha256 } from '@noble/hashes/sha256'
import { jwk, sign as signBytes, verifyJwk } from '../pq/index.ts'

import type {Actor, Command, Data} from '../types.ts'

type Context={actor:Actor,actors:readonly Actor[],id:string,now:string}
type Signed<T>={payload:T,jws:string}
type Timed={issuedAt:string,expires:string}
type Binding=Timed & {exchange:string,subject:string,audience:string,nonce:string,replyKey:string,offer:string}
type Challenge=Binding & {kind:string,issuer:string}
type Application=Binding & {kind:string,consent:boolean,challenge:string,inputs:string}
type Source=Timed & {issuer:string,subject:string,audience:string,claim:string,value:boolean}
type Decision=Timed & {kind:string,subject:string,exchange:string,application:string,credential:string|null,outcome:string}
type Credential={issuer:string,type:string[],validFrom:string,validUntil:string,credentialSubject:{id:string,requirementsMet:boolean}}
type Status=Timed & {kind:string,credential:string,revoked:boolean}
export type ExchangeRecord={
  id:string,owner:string,challenge:Signed<Challenge>,inputs:Signed<Source>[],stage:string,
  application?:Signed<Application>,decision?:Signed<Decision>,credential?:Signed<Credential>,status?:Signed<Status>,
  receipt?:Signed<{kind:string,exchange:string,decision:string,issuedAt:string}>,
  withdrawal?:Signed<{input:string,issuedAt:string}>
}
export type ExchangeState={offer:typeof signedOffer,records:ExchangeRecord[]}
const record=(value:unknown):value is Data=>value!==null&&typeof value==='object'&&!Array.isArray(value)
const issuer='did:example:gateway', payroll='did:example:payroll', bank='did:example:bank'
const credentialType='RentalReadinessCredential'
const context='https://www.w3.org/ns/credentials/v2'
const minute=60_000, day=1440*minute
const bytes=(s:string)=>new TextEncoder().encode(s)
const hex=(data:Uint8Array)=>Array.from(data,x=>x.toString(16).padStart(2,'0')).join('')
const canonical=(x:unknown):string=>Array.isArray(x)?'['+x.map(canonical).join(',')+']':
  record(x)?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}':JSON.stringify(x)
const digest=(profile:string,x:unknown)=>'sha256:'+hex(sha256(bytes(profile+'\0'+canonical(x))))
const profile='zweb.dcx-local/1'
const bundleProfile='zweb.demo-credential/1'
const idOf=(x:unknown)=>digest(profile,x)
const key=(did:string)=>sha256(bytes('PUBLIC-DEMO-ONLY/'+profile+'/'+did))
const issuerKey={...jwk(key(issuer)),kid:issuer+'#demo'}
const base64=(data:Uint8Array)=>btoa(String.fromCharCode(...data)).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_')
const encode=(x:unknown)=>base64(bytes(canonical(x)))
const header=(did:string,type:string)=>encode({alg:'ML-DSA-65',typ:type,kid:did+'#demo'})
const plus=(iso:string,ms:number)=>new Date(Date.parse(iso)+ms).toISOString()
function check(condition:unknown,message:string):asserts condition{if(!condition) throw Error(message)}
const fingerprint=(did:string)=>digest('key/1',jwk(key(did)))
function sign<T>(did:string,payload:T,type='dcx+jws') {
  const h=header(did,type)
  const signature=signBytes(key(did),bytes(h+'.'+encode(payload)))
  return {payload,jws:h+'..'+base64(signature)}
}
function valid(did:string,document:unknown,type='dcx+jws'):document is Signed<Data>{
  if(!record(document)||typeof document.jws!=='string'||!record(document.payload))return false
  try{
    const [h,detached,sig,...rest]=document.jws.split('.')
    if(rest.length!==0 || detached!=='' || h!==header(did,type)) return false
    return verifyJwk(did===issuer?issuerKey:jwk(key(did)),bytes(h+'.'+encode(document.payload)),sig)
  }catch{return false}
}
const inTime=(doc:Timed,now:string)=>doc.issuedAt<=now && now<doc.expires
const offer={
  profile,issuer,kind:'offer',purpose:'Confirm two rental application requirements',
  claims:[{issuer:payroll,claim:'incomeAtLeast6000USD'},{issuer:bank,claim:'activeAccount'}],
  price:{currency:'USD',minor:0},retention:'Synthetic records remain in this local workspace.',
  output:credentialType,policy:1,validity:'Continuing for seven days unless withdrawn'
}
const signedOffer=sign(issuer,offer)
export function initial(_actors?:readonly Actor[]):ExchangeState{return {offer:structuredClone(signedOffer),records:[]}}
function assertOffer(state:ExchangeState) {
  check(valid(issuer,state.offer)&&idOf(state.offer)===idOf(signedOffer),'Untrusted offer or policy version')
}
function holder(id:string,nonce:string){return 'did:example:holder-'+idOf([id,nonce]).slice(7,31)}
function assertChallenge(r:ExchangeRecord){
  const c=r.challenge.payload
  check(valid(issuer,r.challenge)&&c.kind==='challenge'&&c.issuer===issuer&&c.exchange===r.id&&
    c.subject===holder(r.owner,c.nonce)&&c.audience===issuer&&c.replyKey===fingerprint(c.subject)&&
    c.offer===idOf(signedOffer),'Invalid or substituted challenge')
  return c
}
function assertSources(r:ExchangeRecord,c:Challenge,now:string){
  check(r.inputs.length===offer.claims.length,'Required input missing')
  return offer.claims.map(({issuer:source,claim},i)=>{
    const doc=r.inputs[i], p=doc?.payload
    check(valid(source,doc)&&p.issuer===source&&p.subject===c.subject&&p.audience===issuer&&
      p.claim===claim&&typeof p.value==='boolean'&&inTime(p,now),'Source evidence invalid or expired')
    return p.value
  })
}
function assertApplication(r:ExchangeRecord,c:Challenge):asserts r is ExchangeRecord & {application:Signed<Application>}{
  const a=r.application?.payload
  check(valid(c.subject,r.application)&&a&&a.kind==='application'&&a.consent===true&&
    a.subject===c.subject&&a.audience===issuer&&a.replyKey===c.replyKey&&a.nonce===c.nonce&&
    a.offer===c.offer&&a.exchange===r.id&&a.challenge===idOf(r.challenge)&&
    a.inputs===idOf(r.inputs)&&inTime(c,a.issuedAt),'Presentation does not match the challenge')
}
function makeStatus(r:ExchangeRecord,now:string,revoked:boolean){
  return sign(issuer,{kind:'status',credential:idOf(r.credential),issuedAt:now,expires:plus(now,day),revoked})
}
// Verify a portable signed output without reading the issuer's input claims.
// Offline evidence proves only the included status as of its timestamp.
export function inspect(credential:unknown,status:unknown,now:string) {
  if(!valid(issuer,credential,'vc+jwt'))return {signature:false,verdict:'Invalid'}
  const signature=true
  const p=credential.payload
  if(p.issuer!==issuer || !Array.isArray(p.type) || p.type[1]!==credentialType ||
    !record(p.credentialSubject)||p.credentialSubject.requirementsMet!==true || typeof p.credentialSubject.id!=='string'||
    typeof p.validFrom!=='string'||typeof p.validUntil!=='string')
    return {signature,verdict:'Invalid'}
  if(!(p.validFrom<=now && now<p.validUntil)) return {signature,verdict:'Expired'}
  if(!valid(issuer,status))return {signature,verdict:'Unknown status'}
  const s=status.payload
  if(s.kind!=='status'||s.credential!==idOf(credential)||typeof s.issuedAt!=='string'||typeof s.expires!=='string'||
    !inTime({issuedAt:s.issuedAt,expires:s.expires},now))return {signature,verdict:'Unknown status'}
  return {signature,verdict:s.revoked===false?'Valid':s.revoked===true?'Revoked':'Unknown status'}
}
export function exportBundle(r:Pick<ExchangeRecord,'credential'|'status'>) {
  check(r.credential,'No credential to export')
  return {profile:bundleProfile,credential:r.credential,status:r.status,issuerKey:{...issuerKey}}
}
export function readBundle(data:unknown){
  check(record(data)&&data.profile===bundleProfile&&record(data.issuerKey)&&
    canonical(data.issuerKey)===canonical(issuerKey),'Unknown sample profile or issuer')
  return {credential:data.credential,status:data.status}
}
export function apply(state:ExchangeState,cmd:Command,ctx:Context) {
  const {actor,now}=ctx
  const requireRole=(role:string)=>check(actor.kind==='person'&&actor.roles.includes(role),'Requires a '+role+' appointment')
  assertOffer(state)
  if(cmd.type==='exchange.start'){
    requireRole('applicant')
    check(typeof cmd.nonce==='string'&&/^[a-f0-9]{64}$/.test(cmd.nonce),'Expected a fresh 256-bit nonce')
    check(typeof cmd.qualified==='boolean','Select synthetic evidence')
    check(!state.records.some(r=>r.challenge.payload.nonce===cmd.nonce||r.id===ctx.id),'Challenge already exists')
    const subject=holder(actor.id,cmd.nonce)
    const challenge=sign(issuer,{kind:'challenge',issuer,exchange:ctx.id,issuedAt:now,expires:plus(now,10*minute),
      audience:issuer,offer:idOf(state.offer),subject,replyKey:fingerprint(subject),nonce:cmd.nonce})
    const qualified=cmd.qualified
    const inputs=offer.claims.map(({issuer:source,claim},i)=>sign(source,{issuer:source,subject,audience:issuer,
      claim,value:i===0?qualified:true,issuedAt:now,expires:plus(now,14*day)}))
    state.records.unshift({id:ctx.id,owner:actor.id,challenge,inputs,stage:'challenged'})
    return
  }
  const r=state.records.find(item=>item.id===cmd.id)
  check(r,'Unknown exchange')
  const c=assertChallenge(r)
  const owner=()=>{requireRole('applicant');check(actor.id===r.owner,'Requires the original applicant')}
  if(cmd.type==='exchange.present'){
    owner()
    check(r.stage==='challenged'&&!r.application,'Nonce already used')
    check(inTime(c,now),'Challenge expired. Start a new exchange.')
    check(cmd.consent===true&&cmd.challenge===idOf(r.challenge),'Explicit consent to this challenge required')
    assertSources(r,c,now)
    r.application=sign(c.subject,{kind:'application',consent:true,subject:c.subject,audience:issuer,offer:c.offer,
      issuedAt:now,expires:plus(now,60*minute),exchange:r.id,challenge:cmd.challenge,nonce:c.nonce,
      replyKey:c.replyKey,inputs:idOf(r.inputs)})
    r.stage='presented'
    return
  }
  assertApplication(r,c)
  if(cmd.type==='exchange.issue'){
    requireRole('publisher')
    const ownerController=ctx.actors.find(a=>a.id===r.owner)?.controller
    check(ownerController&&actor.controller&&actor.id!==r.owner&&actor.controller!==ownerController,'Independent issuer required')
    check(r.stage==='presented'&&!r.decision,'Application already evaluated')
    check(inTime(r.application.payload,now),'Application expired. Start a new exchange.')
    const ok=assertSources(r,c,now).every(v=>v)
    const vc=ok?sign(issuer,{'@context':[context],id:'urn:'+idOf([r.id,c.nonce]),type:['VerifiableCredential',credentialType],
      issuer,validFrom:now,validUntil:plus(now,7*day),credentialSubject:{id:c.subject,requirementsMet:true}},'vc+jwt'):null
    const decision=sign(issuer,{kind:'decision',exchange:r.id,application:idOf(r.application),subject:c.subject,
      credential:vc?idOf(vc):null,outcome:ok?'issued':'declined',issuedAt:now,expires:plus(now,7*day)})
    r.decision=decision
    r.stage=decision.payload.outcome
    if(vc){r.credential=vc;r.status=makeStatus(r,now,false)}
    return
  }
  check(r.credential && valid(issuer,r.decision)&&r.decision.payload.application===idOf(r.application)&&
    r.decision.payload.credential===idOf(r.credential)&&r.decision.payload.exchange===r.id&&
    r.credential.payload.credentialSubject.id===c.subject,'Decision or response binding invalid')
  const result=inspect(r.credential,r.status,now)
  if(cmd.type==='exchange.import'){
    owner()
    check(r.stage==='issued'&&result.verdict==='Valid','Import requires a fresh, valid issuance')
    r.receipt=sign(c.subject,{kind:'import',exchange:r.id,decision:idOf(r.decision),issuedAt:now})
    r.stage='imported'
    return
  }
  if(cmd.type==='exchange.refresh'||cmd.type==='exchange.revoke'||cmd.type==='exchange.withdraw'){
    requireRole(cmd.type==='exchange.withdraw'?'registrar':'publisher')
    check(['issued','imported'].includes(r.stage)&&valid(issuer,r.status)&&r.status.payload.revoked===false&&
      r.status.payload.credential===idOf(r.credential)&&result.signature,'Cannot update this credential')
    const revoked=cmd.type!=='exchange.refresh'
    if(!revoked) {
      check(result.verdict!=='Expired'&&assertSources(r,c,now).every(v=>v),'No current underlying support')
    }
    if(cmd.type==='exchange.withdraw') r.withdrawal=sign(payroll,{input:idOf(r.inputs[0]),issuedAt:now})
    r.status=makeStatus(r,now,revoked)
    if(revoked) r.stage='revoked'
    return
  }
  throw Error('Unknown exchange command')
}
export const challengeDigest=(r:Pick<ExchangeRecord,'challenge'>)=>idOf(r.challenge)
