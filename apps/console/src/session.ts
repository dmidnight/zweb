import {startRegistration,startAuthentication} from '@simplewebauthn/browser'
import {hash} from '../../../packages/kernel/index.ts'
import {observe} from '../../../packages/kernel/checkpoint.ts'
import {requestProofs} from './HybridApproval'
import type {HybridBinding} from './hybrid'

let activeUser=''
let currentBinding:HybridBinding|undefined
export function bind(id:string,hybrid?:HybridBinding){activeUser=id;currentBinding=hybrid}
export async function api(path:string,body:Record<string,unknown>={}){
 const payment=(path.startsWith('/api/dcx/pay/')||path.startsWith('/api/lease/pay/')||path.startsWith('/api/market/pay/'))&&body.payment
 const headers:Record<string,string>=payment?{'PAYMENT-SIGNATURE':btoa(JSON.stringify(payment))}:{}
 const res=await fetch(path,{method:'POST',headers:{...headers,'Content-Type':'application/json',...(activeUser?{'X-Web5-User':activeUser}:{})},
   body:JSON.stringify(payment?{}:body),redirect:'error',credentials:'same-origin'})
 const data=await res.json()
 if(res.status===401 && activeUser)location.reload()
 if(!res.ok)throw Object.assign(Error(data.error||'Request failed'),{status:res.status,data})
 return data
}
export async function ceremony(kind:string,input:Record<string,unknown>={}){
 const path='/api/auth/'+kind
 const {requestId,options,hybridIntent}=await api(path+'/options',input)
 if(kind==='approve' && currentBinding && !hybridIntent && !input.bindingRequest)
   throw Error('Missing hybrid approval. Reload and check your authority.')
 const extra:Record<string,unknown>={}
 if(hybridIntent){
   if(kind!=='approve'||!currentBinding||typeof input.digest!=='string')throw Error('Unexpected hybrid request.')
   extra.hybridProofs=await requestProofs(hybridIntent,{action:'approve',origin:location.origin,userId:activeUser,digest:input.digest,binding:currentBinding})
 }
 const response=kind==='register'||kind==='add'
   ?await startRegistration({optionsJSON:options})
   :await startAuthentication({optionsJSON:options})
 return api(path+'/verify',{requestId,response,...extra})
}
export async function addDevice(){
 const {approvalId}=await ceremony('approve',{digest:hash(['web5.add-passkey.v1',activeUser])})
 return ceremony('add',{approvalId})
}
export async function command(path:string,body:unknown){
 const input=JSON.parse(JSON.stringify(body))
 const digest=hash(['web5.command.v1',path,path==='/api/org/join'?{tokenHash:hash(input.token)}:input])
 const {approvalId}=await ceremony('approve',{digest,
   ...(path==='/api/auth/remove'?{removeFingerprint:input.fingerprint}:{}),
   ...(path==='/api/auth/hybrid/verify'?{bindingRequest:input}:{})})
 return api(path,{...input,approvalId})
}
export function checkpoint<T extends {realm:string,book:Parameters<typeof observe>[0]}>(w:T){
 const name='web5.wallet/receipt/'+w.realm
 const next=observe(w.book,JSON.parse(localStorage.getItem(name)||'null'))
 localStorage.setItem(name,JSON.stringify(next))
 return w
}
