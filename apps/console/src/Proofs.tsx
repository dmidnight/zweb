import {useState,useRef,useEffect,type FormEvent} from 'react'
import {LockKeyhole, Download} from 'lucide-react'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import {storageKey} from './device-keys'
import './proofs.css'

export type Policy={age:number,issuedAt:number,expiresAt:number,nonce:string,purpose:string,audience:string}
type Task='Prove age'|'Request proof'|'Enroll'|'Accept credential'
const tasks:Task[]=['Prove age','Request proof','Enroll','Accept credential']
const now=()=>Math.floor(Date.now()/1000)
const ages=[18,21,25,65]
function check(test:unknown):asserts test{
 if(!test)throw Error('Invalid input')
}
export function validated(p:Policy){
 const target=new URL(p.audience)
 check(target.origin===p.audience&&(target.protocol==='https:'||target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname))&&
  typeof p.purpose==='string'&&p.purpose.trim()&&p.purpose.length<=256&&!/[\x00-\x1F\u202a-\u202e\u2066-\u2069]/.test(p.purpose)&&
  ages.includes(p.age)&&Number.isSafeInteger(p.issuedAt)&&Number.isSafeInteger(p.expiresAt)&&
  p.issuedAt<=now()&&now()<p.expiresAt&&p.expiresAt-p.issuedAt<=300&&typeof p.nonce==='string'&&/^[0-9a-f]{64}$/.test(p.nonce))
 return p
}
async function read(data:FormData,key:string){
 const file=data.get(key)
 check(file instanceof File&&file.size>0&&file.size<=196608)
 return JSON.parse(await file.text())
}
type Purpose='state'|'credential'
const profile='zweb.age.file/1'
function fileParams(userId:string,purpose:Purpose,iv:Uint8Array<ArrayBuffer>){
 return {name:'AES-GCM',iv,additionalData:bytes([profile,location.origin,userId,purpose])}
}
async function sealed(userId:string,purpose:Purpose,value:object){
 const key=await storageKey(userId)
 const iv=crypto.getRandomValues(new Uint8Array(12))
 const raw=new TextEncoder().encode(JSON.stringify(value))
 try{
  const encrypted=await crypto.subtle.encrypt(fileParams(userId,purpose,iv),key,raw)
  return {profile,iv:iv.toHex(),ciphertext:new Uint8Array(encrypted).toHex()}
 }finally{raw.fill(0)}
}
async function unlock(data:FormData,userId:string,purpose:Purpose){
 const file=await read(data,'locked')
 check(file?.profile===profile&&Object.keys(file).length===3&&
  typeof file.iv==='string'&&/^[0-9a-f]{24}$/.test(file.iv)&&
  typeof file.ciphertext==='string'&&file.ciphertext.length>32&&/^[0-9a-f]+$/.test(file.ciphertext))
 const params=fileParams(userId,purpose,Uint8Array.fromHex(file.iv))
 const raw=new Uint8Array(await crypto.subtle.decrypt(params,await storageKey(userId),Uint8Array.fromHex(file.ciphertext)))
 try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))}finally{raw.fill(0)}
}
function save(name:string,value:unknown){
 const url=URL.createObjectURL(new Blob([JSON.stringify(value)],{type:'application/json'}))
 const a=document.createElement('a')
 a.href=url;a.download=name+'.json';a.click()
 setTimeout(()=>URL.revokeObjectURL(url),1000)
}
function file(label:string,name='input'){
 return <label>{label}<input type="file" name={name} required accept=".json,application/json"/></label>
}
export function useProofWorker(){
 const worker=useRef<Worker|null>(null)
 useEffect(()=>()=>worker.current?.terminate(),[])
 function execute(cmd:object):Promise<Record<string,unknown>>{
  return new Promise((resolve,reject)=>{
   const w=worker.current=new Worker('/assets/proof-worker.js',{type:'module'})
   const timer=setTimeout(()=>{w.terminate();reject()},90000)
   w.onerror=()=>{clearTimeout(timer);w.terminate();reject()}
   w.onmessage=e=>{clearTimeout(timer);w.terminate();if(e.data?.ok)resolve(e.data.result);else reject()}
   w.postMessage(cmd)
  })
 }
 return execute
}
export async function presentAge(data:FormData,policy:Policy,pin:string,userId:string,execute:ReturnType<typeof useProofWorker>){
    const {credential,publicKey}=await unlock(data,userId,'credential')
    check(hash(publicKey)===pin)
    validated(policy)
    const probeKey='zweb.proofConsent/'+hash([userId,pin,policy.audience])
    const date=new Date().toISOString().slice(0,10)
    const prior=JSON.parse(sessionStorage.getItem(probeKey)??'null')
    check(prior?.date!==date||prior?.age===policy.age)
    sessionStorage.setItem(probeKey,JSON.stringify({date,age:policy.age}))
    const presentation=await execute({op:'prove',publicKey,credential,policy,now:now()})
    check(now()<policy.expiresAt)
    return presentation
}
function Panel({task,userId}:{task:Task,userId:string}){
 const [busy,busySet]=useState(false)
 const [error,fail]=useState(false)
 const [done,status]=useState('')
 const [results,resultsSet]=useState<Record<string,unknown>>({})
 const [preview,review]=useState<{policy:Policy,pin:string}>()
 const [pending,request]=useState<{publicKey:unknown,policy:Policy}>()
 const execute=useProofWorker()
 async function run(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  if(busy)return
  const form=event.currentTarget,data=new FormData(form)
  busySet(true);fail(false);status('')
  const pin=String(data.get('pin')).trim()
  try{
   if(task==='Enroll'){
    const {id,nonce,publicKey,keyProof,expiresAt}=await read(data,'input')
    check(typeof id==='string'&&/^[a-f0-9-]{36}$/.test(id)&&hash(publicKey)===pin&&expiresAt>Date.now())
    const {request,state}=await execute({op:'blind',publicKey,keyProof,nonce})
    resultsSet({'private-state':await sealed(userId,'state',{id,state,publicKey}),'issuer-response':{id,request}})
    status('Save both files. Send only issuer-response to the issuer. Keep the encrypted state for acceptance.')
   }else if(task==='Accept credential'){
    const {id,state,publicKey}=await unlock(data,userId,'state')
    const response=await read(data,'input')
    check(id===response.id)
    const credential=await execute({op:'accept',publicKey,state,issued:response.issued})
    resultsSet({'private-credential':await sealed(userId,'credential',{credential,publicKey})})
    status('Credential accepted. Save this encrypted file. Open it on a device enrolled in this workspace account.')
   }else if(task==='Request proof'){
    if(!pending){
     const {publicKey}=await read(data,'input')
     check(hash(publicKey)===pin)
     const time=now()
     const policy=validated({purpose:String(data.get('purpose')),age:Number(data.get('age')),audience:location.origin,
      nonce:crypto.getRandomValues(new Uint8Array(32)).toHex(),issuedAt:time,expiresAt:Math.min(time+300,Math.ceil((time+1)/86400)*86400)})
     request({publicKey,policy});resultsSet({'age-request':{policy,pin}})
     status('Send the request to the holder. Leave this tab open while they generate a proof.')
    }else{
     const {presentation}=await read(data,'presentation')
     const {publicKey,policy}=pending
     const out=await execute({op:'verify',publicKey,presentation,policy:validated(policy),now:now()})
     check(out.valid===true&&now()<policy.expiresAt)
     request(undefined);resultsSet({})
     status('Verified locally. Age '+policy.age+' or older. This request is now spent.')
    }
   }else if(!preview){
    const {policy,pin}=await read(data,'input')
    check(String(data.get('audience')).trim()===policy?.audience)
    check(typeof pin==='string'&&/^sha256:[0-9a-f]{64}$/.test(pin))
    review({policy:validated(policy),pin})
   }else{
    const {policy,pin}=preview
    const presentation=await presentAge(data,policy,pin,userId,execute)
    resultsSet({'age-proof':{presentation}})
    status('Send age-proof only to '+policy.audience+'.')
    review(undefined)
   }
   form.reset()
  }catch{fail(true)}
  finally{busySet(false)}
 }
 const verify=task==='Request proof'
 const accept=task==='Accept credential'
 const enroll=task==='Enroll'
 const finish=Object.keys(results).length>0&&!pending
 return <section className="card stack">
  <h2>{task}</h2>
  {!finish&&<form className="stack" onSubmit={run} autoComplete="off">
   <fieldset className="stack" disabled={busy}>
    {pending?<><p>Waiting for proof of age {pending.policy.age}+ for {pending.policy.purpose}. Expires at {new Date(pending.policy.expiresAt*1000).toLocaleTimeString()}.</p>
     {file('Holder presentation','presentation')}</>:preview?<div className="stack zk-review">
      <h3>Share proof of age {preview.policy.age} or older?</h3>
      <strong>{preview.policy.audience}</strong><p dir="auto">{preview.policy.purpose}</p>
      <p>Confirm the requesting site independently. A request file alone cannot identify its sender. Your proof reveals the issuer key and eligibility. It hides your birthday and credential secret.</p>
      <code>{preview.pin}</code></div>:
     <>{file(enroll?'Issuer offer':accept?'Issued response':verify?'Issuer public key':'Verifier request')}
      {task==='Prove age'&&<label>Expected verifier origin<input name="audience" required type="url" placeholder="https://verifier.example" autoCapitalize="none" spellCheck={false}/></label>}
      {(enroll||verify)&&<label>Trusted issuer fingerprint<input name="pin" required placeholder="sha256:…" spellCheck={false}/></label>}
      {verify&&<><label>Minimum age<select name="age">{ages.map(a=><option key={a}>{a}</option>)}</select></label>
       <label>Purpose<input name="purpose" required maxLength={128}/></label></>}
     </>}
    {(accept||preview)&&file(accept?'Encrypted state':'Encrypted credential','locked')}
    {(accept||preview||enroll)&&<p>To keep access to your private files, <a href="#/security">link another device</a> before clearing site data.</p>}
    <div className="row"><button type="submit" className="btn primary">{busy?'Working locally…':enroll?'Create blinded response':accept?'Seal credential':pending?'Verify proof':verify?'Create request':preview?'Generate proof':'Review request'}</button>
     {(pending||preview)&&<button type="button" className="btn" onClick={()=>{request(undefined);review(undefined);resultsSet({});status('');fail(false)}}>Cancel</button>}</div>
   </fieldset>
  </form>}
  {done&&<p role="status">{done}</p>}
  {error&&<p role="alert">Could not complete this step. Check the origin, issuer, files, eligibility and expiry. Open private files on a device linked to the workspace account that saved them. Repeated threshold changes are blocked in this tab.</p>}
  {Object.entries(results).map(([name,value])=><div key={name}><button className="btn" disabled={busy} onClick={()=>save(name,value)}><Download size={16}/>Save {name}</button></div>)}
  {finish&&<div><button className="btn small" onClick={()=>{resultsSet({});status('')}}>Clear and start over</button></div>}
 </section>
}
export default function Proofs({user}:{user:{id:string}}){
 const [task,choose]=useState<Task>('Prove age')
 return <div className="zk-view stack">
  <div><div className="eyebrow">Hosted workspace</div><h1>Private proofs</h1></div>
  <p><LockKeyhole size={16}/> Prove a minimum age without sharing your birthday. Files stay on this device. This short-lived credential profile checks expiry only and has no early revocation check.</p>
  <div className="row">{tasks.map(t=><button key={t} className={'btn small'+(t===task?' primary':'')} aria-pressed={task===t} onClick={()=>choose(t)}>{t}</button>)}</div>
  <Panel key={user.id+task} task={task} userId={user.id}/>
  <details className="card"><summary>How it works</summary>
   <p>Start with an offer and an independently verified fingerprint from an age issuer. Enroll to create a secret. Accept the issuer’s signed response over a private channel, then keep the encrypted credential. You can back it up in <a href="#/storage">encrypted storage</a>.</p>
   <p>Open a verifier request to review the purpose and threshold before generating a randomized proof. This tab refuses a different age threshold for the same issuer and site during the UTC day. Repeated age checks, issuer choice and your delivery channel may reveal information. Share files through an authenticated channel. Use a trusted build of the workspace app.</p>
  </details>
 </div>
}
