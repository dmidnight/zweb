// An optional, offline emergency path. Ordinary pairing never calls this or
// transfers the controller, precommitted successor or an old device signer.
import {commitment,publicKey,rotate,verify as verifySolo,type Bundle} from '../../../packages/identity/index'
import {open,seal} from '../../../packages/identity/wallet-archive'
import {admin,decode,encode,genesis,sign,validateServices,verify,verifyAuthority,
  type Authority,type Device,type Service} from '../../../packages/wallet/authority'
import {checkSecrets,type Bytes,type Controls,type Secrets} from './local-seal'

const profile='zweb.wallet.recovery/1'
type Snapshot={
  profile:typeof profile
  name:string
  created:number
  bundle:Bundle
  services:Service[]
  successor:string
  files:string
}
type Holder=Secrets&{name:string,authority:Authority}
function expect(value:unknown,message='Invalid DID recovery kit.'):asserts value {
  if(!value)throw Error(message)
}
function object(value:unknown,keys:string[]):asserts value is Record<string,unknown>{
  expect(typeof value==='object'&&value!==null&&!Array.isArray(value)&&
    Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k)))
}
const fresh=()=>crypto.getRandomValues(new Uint8Array(32))
// zweb.solo/1 accepts at most 128 signed events, including inception.
export const rotationsLeft=(bundle:Bundle)=>Math.floor((128-bundle.events.length)/2)
function checkSize(bundle:Bundle){
  expect(rotationsLeft(bundle)>0,'The controller history cannot fit the two required rotation events.')
}
function validateName(name:unknown):asserts name is string {
  expect(typeof name==='string'&&name.length>0&&name.length<=80&&name.trim().normalize('NFC')===name&&!/[\p{Cc}\p{Cf}]/u.test(name))
}
function holder(wallet:Holder){
  const {policy,digest}=verifyAuthority(wallet.authority)
  const {controller,successor,seed}=wallet
  expect(controller&&successor,'Only the controller device can do this.')
  checkSecrets(wallet)
  const {keys,next}=verifySolo(wallet.authority.bundle)
  expect(keys.at(-1)===publicKey(controller)&&next===commitment(successor),'The controller keys do not match this history.')
  expect(policy.devices.some(d=>d.key===publicKey(seed)&&d.rights.includes('admin')),
    'An authorized controller device is required.')
  checkSize(wallet.authority.bundle)
  return {policy,digest,controller,successor}
}

// A new random archive key is split two-of-three. It is unrelated to both the
// record key and any passkey. Omit the active controller and device signers.
// Rebuild authority from the verified solo history on restore, never a
// potentially stale roster or unverified list of grants.
export async function prepareKit(wallet:Holder) {
  const {policy,controller,successor}=holder(wallet)
  validateName(wallet.name)
  const body:Snapshot={
    profile,name:wallet.name,created:Date.now(),bundle:wallet.authority.bundle,
    services:policy.services,successor:encode(successor),files:encode(wallet.files)
  }
  return seal({body,signature:sign(controller,body)})
}

// A previous emergency kit can reveal the precommitted successor. Use that
// key for a single intermediate event, so no kit ever opens the new active
// controller. Publish only after both events and fresh controls are durable.
function rotateEpoch(bundle:Bundle,opening:Bytes,devices:Device[],services:Service[]) {
  checkSize(bundle)
  const controller=fresh(),successor=fresh()
  const wipe=()=>{controller.fill(0);successor.fill(0)}
  try {
    const bridge=rotate(bundle,opening,controller)
    const history=rotate(bridge,controller,successor)
    const authority=genesis(history,controller,devices,services,'private')
    return {authority,controls:{controller,successor},wipe}
  } catch(error) {wipe();throw error}
}

export async function rotateController(wallet:Holder&{
  rotate:(authority:Authority,controller:Bytes,successor:Bytes)=>Promise<void>
},expectedDigest:string){
  const {policy,digest,successor}=holder(wallet)
  expect(digest===expectedDigest,
    'Your device permissions changed. Review them before rotating.')
  const next=rotateEpoch(wallet.authority.bundle,successor,policy.devices,policy.services)
  try {
    verifyAuthority(next.authority,wallet.authority)
    await wallet.rotate(next.authority,next.controls.controller,next.controls.successor)
  } finally {next.wipe()}
}

type Install<T>=(name:string,authority:Authority,seed:Bytes,files:Bytes,controls:Controls)=>Promise<T>

// Return only public review data to the UI. Keep decrypted bytes inside the
// operation and retain one exact rotation for retries after a cancelled prompt.
function recovery(body:Pick<Snapshot,'name'|'created'|'bundle'|'services'>,head:string,successor:Bytes,files:Bytes){
  const seed=fresh()
  let next:ReturnType<typeof rotateEpoch>|undefined
  let busy=false,closed=false
  const close=()=>{
    closed=true
    successor.fill(0);files.fill(0);seed.fill(0);next?.wipe()
  }
  async function install<T>(save:Install<T>,origins=body.services.map(s=>s.origin)):Promise<T>{
    expect(!busy&&!closed,'This recovery attempt is no longer available.')
    busy=true
    try{
      // A backup can predate a provider change. Resolve the user's selection
      // against signed pins, never renderer-supplied keys or new endpoints.
      const services=body.services.filter(s=>origins.includes(s.origin))
      expect(services.length===origins.length,'Unexpected provider in the recovery request.')
      if(next){
        const chosen=next.authority.events[0].body.services
        expect(chosen.length===services.length&&chosen.every((s,i)=>s.origin===services[i].origin),
          'Reopen the kit to change the requested providers.')
      }else next=rotateEpoch(body.bundle,successor,[admin(publicKey(seed))],services)
      const wallet=await save(body.name,next.authority,seed,files,next.controls)
      close()
      return wallet
    }finally{busy=false}
  }
  return {name:body.name,created:body.created,did:body.bundle.did,head,remaining:rotationsLeft(body.bundle),
    services:structuredClone(body.services),install,close}
}
export type Recovery=ReturnType<typeof recovery>
export async function openKit(archive:unknown,shares:unknown[]):Promise<Recovery> {
  const envelope=await open(archive,shares)
  object(envelope,['body','signature'])
  object(envelope.body,['profile','name','created','bundle','services','successor','files'])
  const body=envelope.body as Snapshot
  expect(body.profile===profile&&Number.isSafeInteger(body.created)&&body.created>0)
  validateName(body.name)
  validateServices(body.services)
  const {keys,head,next}=verifySolo(body.bundle)
  checkSize(body.bundle)
  expect(typeof envelope.signature==='string'&&verify(keys.at(-1)!,body,envelope.signature),
    'The controller did not sign this recovery kit.')
  const successor=decode(body.successor,32)
  let files:Bytes|undefined
  try{
    files=decode(body.files,32)
    expect(successor.some(Boolean)&&commitment(successor)===next,'Wrong successor for this DID.')
    expect(files.some(Boolean)&&!files.every((b,i)=>b===successor[i])&&!keys.includes(publicKey(files)),
      'Invalid record key in this recovery kit.')
    const {name,created,bundle,services}=body
    return recovery({name,created,bundle,services},head,successor,files)
  }catch(error){
    successor.fill(0);files?.fill(0)
    throw error
  }
}
