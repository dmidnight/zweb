// Pair two profiles at the same origin. The code, signing seed and ML-KEM
// secret never enter the relay. The user compares both screens before the
// source signs the exact command enrolling the new device.
import {startAuthentication,WebAuthnAbortService,type RegistrationResponseJSON} from '@simplewebauthn/browser'
import {bytes} from '../../../packages/kernel/index'
import {installLinkedKeys,storagePin,withFileKey} from './device-keys'
import {devicePublic,signDevice} from './device-signature'
import {base64url} from './wallet-backup'
import {api,approveCommand,ceremony,enrollPasskey} from './session'
import * as link from './link-crypto'

const path='/api/auth/link/'
type Body=Record<string,unknown>
type State={signal:AbortSignal,expires:number}
function active({signal,expires}:State){
 signal.throwIfAborted()
 if(Date.now()>=expires)throw Error('This link has expired. Start a new link on your enrolled device.')
}
function pause(state:State){
 active(state)
 return new Promise<void>((resolve,reject)=>{
  const done=()=>{state.signal.removeEventListener('abort',abort);resolve()}
  const timer=setTimeout(done,Math.min(1000,state.expires-Date.now()))
  function abort(){clearTimeout(timer);reject(state.signal.reason)}
  state.signal.addEventListener('abort',abort,{once:true})
 })
}

// Only repeat identical requests on an ambiguous transport error. No ceremony
// is repeated and a rejected command never falls back to a different action.
async function request(action:string,body:Body,state:State) {
 for(let i=0;;i++){
  active(state)
  const timeout=AbortSignal.timeout(Math.max(1,Math.min(15000,state.expires-Date.now())))
  try {
   return await api(path+action,body,AbortSignal.any([state.signal,timeout]))
  } catch(error){
   active(state)
   const status=error instanceof Error&&'status' in error?error.status:null
   if(i>=2||typeof status==='number'&&status<500&&status!==408)throw error
   await pause(state)
  }
 }
}
async function poll(action:'review'|'result',channel:string,state:State):Promise<string>{
 const key=action==='review'?'message':'box'
 for(;;){
  const result=await request(action,{channel},state)
  active(state)
  if(typeof result?.[key]==='string')return result[key]
  if(result?.[key]!==null)throw Error('Invalid device link response.')
  await pause(state)
 }
}
// A user can retry a failed or cancelled gesture. Coalesce double clicks and
// remember completed steps, including a successful local key installation.
function step<T>(run:()=>Promise<T>){
 let pending:Promise<T>|undefined
 return ()=>pending??=run().catch(error=>{pending=undefined;throw error})
}

export type Source=Awaited<ReturnType<typeof beginLink>>
export async function beginLink(account:string,signal:AbortSignal){
 signal.throwIfAborted()
 storagePin(account)
 const code=link.code(),channel=link.channel(code)
 const offer=link.validateOffer(await request('options',{channel},{signal,expires:Date.now()+60000}))
 const stop=new AbortController()
 const state={signal:AbortSignal.any([signal,stop.signal]),expires:offer.expires}
 let committed=false
 const cancel=step(async()=>{
  stop.abort()
  if(!committed)await api(path+'cancel',{channel},AbortSignal.timeout(10000))
 })
 signal.addEventListener('abort',()=>{void cancel().catch(()=>{})},{once:true})
 if(signal.aborted)await cancel()
 active(state)
 if(offer.options.user.id!==account)throw Error('The link belongs to a different workspace account.')
 const review=step(async()=>{
  const message=await poll('review',channel,state)
  const packet=await link.openMessage(code,offer,message)
  active(state)
  const comparison=link.comparison(code,offer,packet)
  let approved:Body|undefined
  const approve=step(async()=>{
   active(state)
   if(!approved){
    const pin=storagePin(account)
    const box=await withFileKey(account,seed=>link.sealBox(code,offer,packet,seed,pin))
    active(state)
    approved=await approveCommand(path+'verify',{channel,requestId:offer.requestId,packet,box})
   }
   const reply=await request('verify',approved,state)
   if(reply?.ok!==true)throw Error('Device enrollment was not confirmed.')
   committed=true
   approved=undefined
  })
  return {comparison,approve}
 })
 return {code,expires:offer.expires,review,cancel}
}

export type Target=Awaited<ReturnType<typeof receiveLink>>
export async function receiveLink(code:string,signal:AbortSignal){
 const channel=link.channel(code)
 const offer=link.validateOffer(await request('fetch',{channel},{signal,expires:Date.now()+60000}))
 const state={signal,expires:offer.expires}
 const {options,confirmation,requestId}=offer
 const account=options.user.id
 active(state)
 storagePin(account)
 const signer=crypto.getRandomValues(new Uint8Array(32))
 const kem=crypto.getRandomValues(new Uint8Array(64))
 const expiry=setTimeout(wipe,offer.expires-Date.now())
 function wipe(){
  clearTimeout(expiry)
  signer.fill(0)
  kem.fill(0)
  signal.removeEventListener('abort',wipe)
 }
 signal.addEventListener('abort',wipe,{once:true})
 try{
  const devicePublicKey=base64url(await devicePublic(signer))
  const userHandle=link.handle(account,devicePublicKey)
  const recipient=link.recipient(kem)
  const name='Workspace '+account.slice(0,8)
  const label=name+' · '+userHandle.slice(0,8)
  active(state)
  let response:RegistrationResponseJSON|undefined
  let submission:{packet:link.Packet,message:string}|undefined
  let enrolling:Promise<Awaited<ReturnType<typeof register>>>|undefined
  async function register(attachment:AuthenticatorAttachment){
   active(state)
   if(!submission){
    // A per-device user handle prevents a synced credential manager from
    // replacing the source passkey when it sees the same wallet again.
    const abort=()=>WebAuthnAbortService.cancelCeremony()
    signal.addEventListener('abort',abort,{once:true})
    let assertion
    try{
     response??=await enrollPasskey({...options,user:{id:userHandle,name:label,displayName:label}},attachment)
     active(state)
     assertion=await startAuthentication({optionsJSON:{
      rpId:location.hostname,challenge:confirmation,userVerification:'required',
      hints:attachment==='platform'?['client-device']:['hybrid','security-key'],
      allowCredentials:[{id:response.id,type:'public-key',transports:response.response.transports}],
      timeout:90000
     }})
    } finally {signal.removeEventListener('abort',abort)}
    active(state)
    if(assertion.id!==response.id||assertion.response.userHandle&&assertion.response.userHandle!==userHandle)
     throw Error('Confirm the passkey you just created.')
    const payload=bytes(['zweb.device/1',location.origin,'link',requestId,options.challenge,response,devicePublicKey,recipient])
    const deviceSignature=base64url(await signDevice(signer,payload))
    const packet={response,assertion,devicePublicKey,deviceSignature,recipient}
    submission={packet,message:await link.sealMessage(code,offer,packet)}
   }
   const {packet,message}=submission
   const posted=await request('submit',{channel,message},state)
   if(posted?.ok!==true)throw Error('Device link request was not confirmed.')
   const comparison=link.comparison(code,offer,packet)
   let installed=false
   const wait=step(async()=>{
    const box=await poll('result',channel,state)
    const {storage,pin}=await link.openBox(code,offer,packet,box,kem)
    try{
     active(state)
     await installLinkedKeys(account,packet.response.id,userHandle,signer,storage,pin,signal)
     installed=true
     wipe()
    }finally{storage.fill(0)}
   })
   const login=step(async()=>{
    signal.throwIfAborted()
    if(!installed)throw Error('Wait for approval on your enrolled device.')
    const {user}=await ceremony('login',{credentialId:packet.response.id,userHandle})
    if(user?.id!==account)throw Error('The linked workspace account was not confirmed.')
    // The credential and local keys are durable. Failure to close an expired
    // mailbox must not stop sign-in or make the user repeat enrollment.
    await api(path+'finish',{channel},AbortSignal.timeout(5000)).catch(()=>{})
   })
   return {comparison,wait,login}
  }
  function enroll(attachment:AuthenticatorAttachment='platform'){
   return enrolling??=register(attachment).catch(error=>{enrolling=undefined;throw error})
  }
  return {name,expires:offer.expires,enroll}
 }catch(error){wipe();throw error}
}
