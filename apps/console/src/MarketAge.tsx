import {useEffect,useRef,useState,type FormEvent} from 'react'
import {hash} from '../../../packages/kernel/index.ts'
import {presentAge,useProofWorker,validated,type Policy} from './Proofs'
import {command} from './session'

type Challenge={policy:Policy,pin:string,publicKey:unknown}
type Props={applicationId:string,userId:string,refresh:()=>Promise<void>}
export default function MarketAge(props:Props){
 return <Gate key={JSON.stringify([props.applicationId,props.userId])} {...props}/>
}
function Gate({applicationId,userId,refresh}:Props){
 const [request,setRequest]=useState<Challenge>()
 const [busy,setBusy]=useState(false)
 const [error,setError]=useState('')
 const [verified,setVerified]=useState(false)
 const active=useRef(true)
 const execute=useProofWorker()
 useEffect(()=>{active.current=true;return ()=>{active.current=false}},[])
 async function begin(){
  if(busy)return
  setBusy(true);setError('')
  try{
   const {policy,pin,publicKey}:Challenge=await command('/api/market/age/request',{applicationId})
   if(validated(policy).audience!==location.origin||pin!==hash(publicKey))throw Error()
   setRequest({policy,pin,publicKey})
  }catch{setError('Could not obtain a valid request. Check issuer availability, workspace origin and device time.')}
  finally{setBusy(false)}
 }
 async function submit(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  if(!request||busy||verified)return
  const form=event.currentTarget, data=new FormData(form)
  if(String(data.get('pin')).trim()!==request.pin){
   setError('Issuer fingerprints differ. Check with your trusted issuer before continuing.')
   return
  }
  setBusy(true);setError('')
  try{
   const {policy,pin}=request
   const presentation=await presentAge(data,policy,pin,userId,execute)
   if(!active.current)return
   form.reset()
   const accepted=await command('/api/market/age/confirm',{applicationId,presentation})
   if(accepted.status!=='eligible')throw Error()
   setVerified(true)
   await refresh().catch(()=>setError('Proof accepted. Refresh your applications to continue.'))
  }catch{setError('Proof unavailable or rejected. Check eligibility, expiry and application status. Open the credential with the workspace account that saved it. This tab blocks changing thresholds for a site and issuer during the UTC day.')}
  finally{setBusy(false)}
 }
 return <div className="zk-view stack">
  {verified?<p role="status">Age proof accepted.</p>:!request?<>
   <p>Use your encrypted <a href="#/proofs">age credential</a>. Proof generation stays on this device.</p>
   <div><button className="btn" disabled={busy} onClick={begin}>Request age proof</button></div>
  </>:<form autoComplete="off" onSubmit={submit}>
   <fieldset disabled={busy} className="stack">
    <div className="zk-review stack">
     <strong>Prove age {request.policy.age} or older to {request.policy.audience}</strong>
     <p dir="auto">{request.policy.purpose}</p>
     <code>{request.pin}</code>
     <p>Compare this fingerprint with your issuer’s trusted copy. Your application will be linked to this proof. Your birthday and credential stay private. Expires at {new Date(request.policy.expiresAt*1000).toLocaleTimeString()}.</p>
    </div>
    <label>Trusted age issuer fingerprint<input name="pin" required spellCheck={false} autoCapitalize="none" placeholder="sha256:…"/></label>
    <label>Age credential<input type="file" name="locked" accept=".json,application/json" required/></label>
    <p>Your browser opens the credential locally. Only the proof goes to the marketplace.</p>
    <div className="row">
     <button className="btn primary" type="submit">{busy?'Checking proof…':'Submit age proof'}</button>
     <button className="btn" type="button" onClick={()=>{setRequest(undefined);setError('')}}>Cancel</button>
    </div>
   </fieldset>
  </form>}
  {error&&<p role="alert">{error}</p>}
 </div>
}
