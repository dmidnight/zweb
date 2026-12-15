// Portable authority is verified from the self-certifying history. A device
// may change the roster only while it is an administrator in the prior event.
import {sha256} from '@noble/hashes/sha256'
import {verify as verifySolo,publicKey,type Bundle} from '../identity/index.ts'
import {bytes,hash} from '../kernel/index.ts'
import * as pq from '../pq/index.ts'

const profile='zweb.wallet.policy/1'
const orderedRights=['read','write','delete','admin'] as const
export type Rights=typeof orderedRights[number]
export type Device={key:string,rights:Rights[]}
export type Service={origin:string,pin:string}
export type Visibility='private'|'public'
export type Policy={
  profile:typeof profile,did:string,head:string,seq:number,previous:string|null,
  signer:string,devices:Device[],services:Service[],visibility:Visibility
}
export type Event={body:Policy,signature:string}
export type Authority={bundle:Bundle,events:Event[]}
export type Verified={
  policy:Policy,digest:string,
  document:ReturnType<typeof verifySolo>['document']&{service?:ReturnType<typeof projectServices>}
}

function check(ok:unknown,reason:string):asserts ok {
  if(!ok)throw Error(reason)
}
function fields(value:unknown,names:string[]):asserts value is Record<string,unknown> {
  check(value!==null&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===names.length&&names.every(k=>Object.hasOwn(value,k)),
    'Invalid wallet authority fields.')
}

export function encode(raw:Uint8Array):string {
  if(typeof raw.toBase64==='function')return raw.toBase64({alphabet:'base64url',omitPadding:true})
  let ascii=''
  for(let i=0;i<raw.length;i+=8192)ascii+=String.fromCharCode(...raw.subarray(i,i+8192))
  return btoa(ascii).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
export function decode(value:string,size?:number):Uint8Array<ArrayBuffer> {
  check(typeof value==='string'&&(size===undefined||value.length===Math.ceil(size*4/3))&&
    value.length%4!==1&&/^[A-Za-z0-9_-]*$/.test(value),'Invalid base64url value.')
  const raw=typeof Uint8Array.fromBase64==='function'
    ?Uint8Array.fromBase64(value,{alphabet:'base64url'})
    :Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  check(encode(raw)===value,'Noncanonical base64url value.')
  return raw
}

export const deviceKey=publicKey
export const admin=(key:string):Device=>({key,rights:[...orderedRights]})
export function sign(seed:Uint8Array,value:unknown):string {
  return encode(pq.sign(seed,bytes(value)))
}
export function verify(key:string,value:unknown,signature:string):boolean {
  try {return pq.verify(decode(key,1952),bytes(value),decode(signature,3309))}
  catch {return false}
}

export function validOrigin(origin:unknown):origin is string {
  if(typeof origin!=='string'||origin.length>2048)return false
  try {
    const u=new URL(origin)
    if(u.origin!==origin||u.port==='0'||u.hostname.length>253)return false
    if(u.protocol==='http:')return u.hostname==='localhost'
    // URL already parsed and normalized bracketed IPv6. Also require DNS
    // labels for other hosts as URL alone accepts underscores and final dots.
    return u.protocol==='https:'&&(u.hostname.startsWith('[')||
      u.hostname.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))
  } catch { return false }
}
export function validateServices(services:unknown):asserts services is Service[] {
  check(Array.isArray(services)&&services.length<=8,'Expected up to eight storage providers.')
  const origins=new Set<string>(),pins=new Set<string>()
  for(const service of services) {
    fields(service,['origin','pin'])
    const {origin,pin}=service
    check(validOrigin(origin),'Expected an exact HTTPS origin or local development origin.')
    check(typeof pin==='string'&&/^sha256:[a-f0-9]{64}$/.test(pin)&&pin!=='sha256:'+'0'.repeat(64),
      'Invalid provider fingerprint.')
    check(!origins.has(origin)&&!pins.has(pin),'Duplicate storage provider or provider key.')
    origins.add(origin)
    pins.add(pin)
  }
}
export function projectServices(did:string,services:Service[]) {
  validateServices(services)
  return services.map(({origin,pin},index)=>({
    id:did+'#dwn-'+(index+1),type:'DecentralizedWebNode' as const,serviceEndpoint:origin,pin
  }))
}

// Match zweb.solo/1's hidden successor commitment without access to its seed.
function commitment(key:string) {
  const digest=sha256(new TextEncoder().encode('zweb.solo.key/1:'+key))
  return 'I'+encode(Uint8Array.of(0,...digest)).slice(1)
}
function roster(devices:unknown,controllers:Set<string>,next:string,retired:Set<string>) {
  check(Array.isArray(devices)&&devices.length>0&&devices.length<=16,'Expected one to sixteen devices.')
  const keys=new Set<string>(),admins=new Set<string>()
  for(const row of devices) {
    fields(row,['key','rights'])
    const {key,rights}=row
    check(typeof key==='string'&&decode(key,1952).some(Boolean),'Invalid device signing key.')
    check(!controllers.has(key)&&commitment(key)!==next,'Device and controller keys must be distinct.')
    check(!keys.has(key)&&!retired.has(key),'Duplicate or retired device key.')
    keys.add(key)
    check(Array.isArray(rights)&&rights.length>0&&rights.length<=orderedRights.length,'Invalid device rights.')
    let index=-1
    for(const right of rights) {
      const position=orderedRights.indexOf(right)
      check(position>index,'Unknown, repeated or out-of-order device right.')
      index=position
    }
    if(rights.includes('admin')) {
      check(rights.length===orderedRights.length,'An administrator requires all rights.')
      admins.add(key)
    }
  }
  check(admins.size>0,'Keep at least one administrator.')
  return {keys,admins}
}

function validate(value:unknown):Verified {
  fields(value,['bundle','events'])
  const {bundle,events}=value
  check(Array.isArray(events)&&events.length>0&&events.length<=64,
    'Expected one to 64 signed policy events. Rotate the controller to begin a new epoch.')
  const solo=verifySolo(bundle)
  const {did,head,next,document}=solo
  const controllers=new Set(solo.keys),retired=new Set<string>()
  let previous:string|null=null,privateSeen=false
  let current={keys:new Set<string>(),admins:new Set([solo.keys.at(-1)!])}
  for(const [seq,event] of events.entries()) {
    fields(event,['body','signature'])
    const {body,signature}=event
    fields(body,['profile','did','head','seq','previous','signer','devices','services','visibility'])
    check(body.profile===profile&&body.did===did&&body.head===head&&body.seq===seq&&
      !Object.is(body.seq,-0)&&body.previous===previous,'Invalid policy history or controller head.')
    check(typeof body.signer==='string'&&current.admins.has(body.signer),
      seq===0?'The controller must sign the initial policy.':'The previous policy did not authorize this signer.')
    check(body.visibility==='private'||body.visibility==='public','Invalid policy visibility.')
    if(body.visibility==='private')privateSeen=true
    check(!privateSeen||body.visibility!=='public','Use a signed service descriptor to keep prior private policies private.')
    validateServices(body.services)
    const replacement=roster(body.devices,controllers,next,retired)
    check(typeof signature==='string'&&verify(body.signer,body,signature),'Invalid wallet policy signature.')
    for(const key of current.keys)if(!replacement.keys.has(key))retired.add(key)
    current=replacement
    previous=hash(event)
  }
  const policy:Policy=events.at(-1).body
  const service=policy.visibility==='public'?projectServices(did,policy.services):[]
  return {policy:structuredClone(policy),digest:previous!,document:service.length?{...document,service}:document}
}

export function verifyAuthority(value:unknown,prior?:Authority):Verified {
  const verified=validate(value)
  if(prior!==undefined) {
    const pinned=validate(prior)
    const {bundle,events}=value as Authority
    // Both solo histories passed signature verification. Solo heads commit
    // to raw event bytes, so a fresh valid signature does not create a fork.
    check(bundle.did===prior.bundle.did&&prior.bundle.events.every(({raw},i)=>
      bundle.events[i]?.raw===raw),'Different DID, rollback or conflicting controller history.')
    // The last pinned digest commits to every preceding signed roster.
    // A forward controller rotation alone may replace the policy epoch.
    if(pinned.policy.head===verified.policy.head) {
      const ancestor=events[pinned.policy.seq]
      check(ancestor&&hash(ancestor)===pinned.digest,'Rollback or conflicting device policy.')
    }
  }
  return verified
}

function append(bundle:Bundle,events:Event[],seed:Uint8Array,body:Policy):Authority {
  const event={body,signature:sign(seed,body)}
  const result=structuredClone({bundle,events:[...events,event]})
  verifyAuthority(result)
  return result
}
export function genesis(bundle:Bundle,controllerSeed:Uint8Array,devices:Device[],
  services:Service[]=[],visibility:Visibility='private'):Authority {
  const {did,head}=verifySolo(bundle)
  return append(bundle,[],controllerSeed,{profile,did,head,seq:0,previous:null,
    signer:deviceKey(controllerSeed),devices,services,visibility})
}
export function advance(authority:Authority,signerSeed:Uint8Array,
  changes:Partial<Pick<Policy,'devices'|'services'|'visibility'>>):Authority {
  const {policy,digest}=verifyAuthority(authority)
  check(Object.keys(changes).every(k=>['devices','services','visibility'].includes(k)),'Invalid wallet policy change.')
  return append(authority.bundle,authority.events,signerSeed,{
    ...policy,...changes,seq:policy.seq+1,previous:digest,signer:deviceKey(signerSeed)
  })
}
