// A gateway routes a query. The DID controller alone authorizes the public
// service list. Neither a device roster nor a private provider list is sent.
import {verify as verifySolo,type Bundle} from '../identity/index.ts'
import {bytes,hash} from '../kernel/index.ts'
import {projectServices,sign,validOrigin,validateServices,verify,type Service} from './authority.ts'
import {post} from './wire.ts'

const profile='zweb.wallet.services/1'
const day=86_400_000
type Body={
  profile:typeof profile,did:string,head:string,version:number,previous:string|null,
  services:Service[],expires:number
}
export type Publication={bundle:Bundle,descriptor:{body:Body,signature:string}}
export type Resolution={
  did:string,head:string,version:number,digest:string,expires:number,services:Service[],
  publication:Publication,
  document:ReturnType<typeof verifySolo>['document']&{service?:ReturnType<typeof projectServices>}
}
function check(ok:unknown,reason:string):asserts ok {
  if(!ok)throw Error(reason)
}
function fields(value:unknown,names:string[]):asserts value is Record<string,unknown> {
  check(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===names.length&&
    names.every(k=>Object.hasOwn(value,k)),'Unexpected service descriptor fields.')
}
function identifier(did:string) {
  check(typeof did==='string'&&/^did:zweb:solo:I[A-P][A-Za-z0-9_-]{42}$/.test(did),'Invalid solo DID.')
}

// Expired records are useful as rollback barriers, never as routing hints.
function validate(value:unknown,did:string,fresh:boolean,trustedHead?:string) {
  identifier(did)
  fields(value,['bundle','descriptor'])
  const {bundle,descriptor}=value
  fields(descriptor,['body','signature'])
  const {body,signature}=descriptor
  fields(body,['profile','did','head','version','previous','services','expires'])
  const {version,previous,expires}=body
  check(body.profile===profile&&body.did===did,'Unexpected service profile or DID.')
  check(typeof version==='number'&&Number.isSafeInteger(version)&&version>0&&
    (version===1?previous===null:typeof previous==='string'&&/^sha256:[a-f0-9]{64}$/.test(previous)&&
      previous!=='sha256:'+'0'.repeat(64)),'Invalid service version or predecessor.')
  const now=Date.now()
  check(typeof expires==='number'&&Number.isSafeInteger(expires)&&expires>0&&expires<=now+30*day,
    'Invalid service expiry.')
  check(!fresh||expires>now,'The service descriptor has expired.')
  validateServices(body.services)
  const solo=verifySolo(bundle,trustedHead)
  check(solo.did===did&&solo.head===body.head,'Services do not match this identity history.')
  check(typeof signature==='string'&&verify(solo.keys.at(-1)!,body,signature),
    'Invalid service descriptor signature.')
  check(bytes(value).length<=1_048_576,'Publication exceeds 1 MiB.')
  return {publication:structuredClone(value as Publication),document:solo.document}
}

function extension(current:Publication,prior:Publication) {
  // Both histories were independently verified. The signed event bytes,
  // not the potentially randomized signature bytes, define their heads.
  check(prior.bundle.events.every((event,i)=>current.bundle.events[i]?.raw===event.raw),
    'Rollback or conflicting controller history.')
  const {body}=current.descriptor
  const before=prior.descriptor
  if(body.head!==before.body.head) {
    check(body.version===1,'A controller rotation requires the first service descriptor for that epoch.')
  }else if(body.version===before.body.version) {
    check(hash(current.descriptor)===hash(before),'Conflicting service descriptors at the same version.')
  }else{
    check(body.version===before.body.version+1&&body.previous===hash(before),
      'Service history rollback, gap or conflicting predecessor.')
  }
}

export function verifyPublication(value:unknown,did:string,prior?:Publication,trustedHead?:string):Resolution {
  const {publication:current,document}=validate(value,did,true,trustedHead)
  if(prior!==undefined)extension(current,verifyStored(prior,did))
  const {head,version,services,expires}=current.descriptor.body
  const service=projectServices(did,services)
  return {publication:current,did,head,version,expires,services:structuredClone(services),
    digest:hash(current.descriptor),document:service.length?{...document,service}:document}
}

// The caller chooses the exact public services after explicit consent. An
// empty signed list withdraws endpoints. It cannot erase third-party copies.
export function publication(bundle:Bundle,controller:Uint8Array,services:Service[],previous?:Publication,
  expires=Date.now()+7*day):Publication {
  const {did,head}=verifySolo(bundle)
  validateServices(services)
  const prior=previous===undefined?undefined:verifyStored(previous,did)
  const same=prior?.descriptor.body.head===head?prior.descriptor:undefined
  const body:Body={profile,did,head,version:(same?.body.version??0)+1,
    previous:same?hash(same):null,services,expires}
  const item={bundle,descriptor:{body,signature:sign(controller,body)}}
  const signed=validate(item,did,true).publication
  if(prior)extension(signed,prior)
  return signed
}

// Pin explicitly so an untrusted query cannot silently replace a checkpoint.
// Re-read the last pin on save in case a concurrent lookup just advanced it.
type Pins=Pick<Storage,'getItem'|'setItem'>
const key=(did:string)=>'zweb.directory/1/'+did
export function verifyStored(value:unknown,did:string):Publication {
  return validate(value,did,false).publication
}
export function stored(did:string,pins:Pins=localStorage):Publication|undefined {
  identifier(did)
  const item=pins.getItem(key(did))
  if(item===null)return
  return verifyStored(JSON.parse(item),did)
}
export function remember(item:Publication,pins:Pins=localStorage):void {
  const did=item.bundle.did
  const result=verifyPublication(item,did,stored(did,pins))
  pins.setItem(key(did),JSON.stringify(result.publication))
}

export async function publish(origin:string,item:Publication,signal?:AbortSignal):Promise<Resolution> {
  check(validOrigin(origin),'Choose an HTTPS gateway or HTTP localhost.')
  const did=item.bundle.did
  const expected=verifyPublication(item,did)
  const reply=await post(origin,'directory/publish',{publication:expected.publication},signal)
  fields(reply,['publication'])
  const result=verifyPublication(reply.publication,did)
  check(hash(result.publication)===hash(expected.publication),'Gateway did not acknowledge this publication.')
  return result
}
export async function resolve(origin:string,did:string,prior?:Publication,signal?:AbortSignal,trustedHead?:string):Promise<Resolution> {
  identifier(did)
  check(validOrigin(origin),'Choose an HTTPS gateway or HTTP localhost.')
  const pin=prior===undefined?undefined:verifyStored(prior,did)
  const reply=await post(origin,'directory/resolve',{did},signal)
  fields(reply,['publication'])
  return verifyPublication(reply.publication,did,pin,trustedHead)
}
