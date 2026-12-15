import {createDeviceProof,loginHint,signerIds} from "./device-keys"
import {startRegistration,startAuthentication,type PublicKeyCredentialRequestOptionsJSON,type PublicKeyCredentialCreationOptionsJSON} from '@simplewebauthn/browser'
import {hash} from '../../../packages/kernel/index.ts'
import {observe} from '../../../packages/kernel/checkpoint.ts'
import {requestProofs} from './WitnessedApproval'
import type {WitnessedBinding} from './witnessed'

let activeUser=''
let currentBinding:WitnessedBinding|undefined
export function bind(id:string,witnessed?:WitnessedBinding){activeUser=id;currentBinding=witnessed}
export async function enrollPasskey(options:PublicKeyCredentialCreationOptionsJSON,attachment?:AuthenticatorAttachment){
 // Initial setup explicitly requests the chosen authenticator. Keep all
 // providers available for additions and replacements, which may exclude a
 // credential already on this device.
 return startRegistration({optionsJSON:{
  ...options,hints:attachment==='cross-platform'?['hybrid','security-key']:['client-device'],
  authenticatorSelection:{...options.authenticatorSelection,...(attachment?{authenticatorAttachment:attachment}:{})}
 }})
}
async function assertPasskey(options:PublicKeyCredentialRequestOptionsJSON,ids:Set<string>){
 // Anonymous login stays discoverable. Explicit login binds a credential
 // and user handle before presenting the prompt. Approval lists are narrowed
 // to eligible IDs with a local signer.
 const allowed=options.allowCredentials?.filter(entry=>ids.has(entry.id))
 if(options.allowCredentials?.length && !allowed?.length)
  throw Error('No eligible passkey in this profile. Use the browser or app where you enrolled that passkey.')
 const response=await startAuthentication({optionsJSON:{...options,allowCredentials:allowed,hints:['client-device']}})
 if(!ids.has(response.id))throw Error('This passkey has no signing key here. Choose Link this device and approve from an enrolled device.')
 return response
}
export async function api(path:string,body:Record<string,unknown>={},signal?:AbortSignal){
 const payment=(path.startsWith('/api/dcx/pay/')||path.startsWith('/api/lease/pay/')||path.startsWith('/api/market/pay/'))&&body.payment
 const headers:Record<string,string>=payment?{'PAYMENT-SIGNATURE':btoa(JSON.stringify(payment))}:{}
 const res=await fetch(path,{method:'POST',headers:{...headers,'Content-Type':'application/json',...(activeUser?{'X-Web5-User':activeUser}:{})},
   body:JSON.stringify(payment?{}:body),redirect:'error',credentials:'same-origin',signal})
 const data=await res.json()
 if(res.status===401 && activeUser)location.reload()
 if(!res.ok)throw Object.assign(Error(data.error||'Request failed'),{status:res.status,data})
 return data
}
export async function ceremony(kind:string,input:Record<string,unknown>={},attachment:AuthenticatorAttachment='platform'){
 const creating=kind==='register'||kind==='add'
 const ids=creating?undefined:await signerIds()
 if(ids && !ids.size)throw Error('This profile has no wallet signing key. Choose Link this device and approve from an enrolled device.')
 if(kind==='login'&&ids?.size===1&&!input.credentialId){
  input=await loginHint([...ids][0])??input
 }
 const path='/api/auth/'+kind
 const {requestId,options,witnessedIntent}=await api(path+'/options',input)
 const scoped=kind==='login'&&typeof input.credentialId==='string'
 if(scoped&&(!ids?.has(String(input.credentialId))||options.rpId!==location.hostname||
    options.userVerification!=='required'||options.allowCredentials?.length!==1||
    options.allowCredentials[0].id!==input.credentialId))throw Error('The sign-in request does not match this profile.')
 if(kind==='approve' && currentBinding && !witnessedIntent && !input.bindingRequest)
   throw Error('Missing witness approval. Reload and check your authority.')
 const extra:Record<string,unknown>={}
 if(witnessedIntent){
   if(kind!=='approve'||!currentBinding||typeof input.digest!=='string')throw Error('Unexpected witness request.')
   extra.witnessedProofs=await requestProofs(witnessedIntent,{action:'approve',origin:location.origin,userId:activeUser,digest:input.digest,binding:currentBinding})
 }
 const response=ids?await assertPasskey(options,ids):await enrollPasskey(options,kind==='register'?attachment:undefined)
 if(scoped&&('userHandle' in response.response&&response.response.userHandle&&response.response.userHandle!==input.userHandle||
    response.id!==input.credentialId))throw Error('The passkey does not match this device.')
 const device=await createDeviceProof(kind,requestId,options.challenge,response,options.user?.id)
 return api(path+'/verify',{requestId,response,...extra,...device})
}
export async function addDevice(){
 const {approvalId}=await ceremony('approve',{digest:hash(['web5.add-passkey.v1',activeUser])})
 return ceremony('add',{approvalId})
}
// Keep the exact approved body in memory until an idempotent command's
// response arrives. Retrying transport must not prompt for a second approval.
export async function approveCommand(path:string,body:unknown):Promise<Record<string,unknown>>{
 const input=JSON.parse(JSON.stringify(body))
 const digest=hash(['web5.command.v1',path,path==='/api/org/join'?{tokenHash:hash(input.token)}:input])
 const {approvalId}=await ceremony('approve',{digest,
   ...(path==='/api/auth/remove'?{removeFingerprint:input.fingerprint}:{}),
   ...(path==='/api/auth/witnessed/verify'?{bindingRequest:input}:{})})
 if(typeof approvalId!=='string'||!approvalId)throw Error('Missing wallet approval.')
 return {...input,approvalId}
}
export async function command(path:string,body:unknown){
 return api(path,await approveCommand(path,body))
}
export function checkpoint<T extends {realm:string,book:Parameters<typeof observe>[0]}>(w:T){
 const name='web5.wallet/receipt/'+w.realm
 const next=observe(w.book,JSON.parse(localStorage.getItem(name)||'null'))
 localStorage.setItem(name,JSON.stringify(next))
 return w
}
