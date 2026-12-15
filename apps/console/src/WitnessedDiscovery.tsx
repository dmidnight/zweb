import {useEffect,useState} from 'react'
import {api,command} from './session'
import {readHistory,type WitnessedBinding} from './witnessed'
import {signLocator} from './WitnessedApproval'
import {errorMessage} from './errors'

type Pin=Pick<WitnessedBinding,'did'|'head'|'epoch'>
type Status={active:boolean,enabled:boolean,checkpoint:Pin|null,expires:number|null}
type State={status:Status,server:boolean}
const prefix='/api/network/witnessed/'
async function load():Promise<State>{
  const [status,node]=await Promise.all([api(prefix+'status'),api('/api/network/status')])
  return {status,server:node.enabled&&node.mode==='server'}
}

export function WitnessedDiscovery({pin}:{pin:WitnessedBinding}){
  const [state,update]=useState<State>()
  const [busy,setBusy]=useState(false)
  const [error,report]=useState('')
  const [history,select]=useState<unknown[]>()
  const [consent,confirm]=useState(false)
  const [revision,reload]=useState(0)
  useEffect(()=>{
    let live=true
    load().then(s=>{if(live)update(s)}).catch(e=>{if(live)report(errorMessage(e))})
    return ()=>{live=false}
  },[revision])
  const {status,server}=state??{}
  const expires=status?.expires
  const active=status?.active&&server&&expires&&expires*1000>Date.now()
  useEffect(()=>{
    if(!active||!expires)return
    const id=setTimeout(()=>reload(n=>n+1),Math.max(0,expires*1000-Date.now())+100)
    return ()=>clearTimeout(id)
  },[active,expires])
  async function run(op:()=>Promise<void>){
    if(busy)return
    report('');setBusy(true)
    try{await op()}
    catch(e){report(errorMessage(e))}
    finally{setBusy(false)}
  }
  async function choose(file?:File){
    select(undefined);confirm(false)
    if(!file)return
    const data=await readHistory(file)
    const b=data.binding
    if(b.did!==pin.did||b.head!==pin.head||b.network!==pin.network||b.epoch!==pin.epoch)
      throw Error('Choose the exact public history currently bound to this workspace account.')
    select(data.history)
  }
  async function publish(){
    if(!consent||!history||!server)return
    const {intent}=await api(prefix+'options')
    const advertisement=await signLocator(intent,pin)
    await command(prefix+'publish',{history,advertisement})
    confirm(false);select(undefined)
    update(await load())
  }
  async function withdraw(){
    if(!status?.checkpoint)return
    const {did,head}=status.checkpoint
    await command(prefix+'withdraw',{did,head})
    update(await load())
  }
  return <div className="stack witnessed-discovery">
    <div className="page-head">
      <h3>Public discovery</h3>
      <button className="btn small" disabled={busy} onClick={()=>run(async()=>update(await load()))}>Refresh status</button>
    </div>
    {status&&<p role="status">{active?'Public locator active':status.enabled?'Locator inactive':'Not advertised'}
      {status.enabled&&expires?' · '+(expires*1000>Date.now()?'Expires ':'Expired ')+new Date(expires*1000).toLocaleString():''}</p>}
    {status?.enabled&&status.checkpoint&&<div>
      <p>Published head</p><code>{status.checkpoint.head}</code>
      <div><button className="btn" disabled={busy} onClick={()=>run(withdraw)}>Withdraw locator</button></div>
    </div>}
    {state&&!server&&<p className="muted">Publication requires a discovery node in server mode.</p>}
    {server&&!active&&<details>
      <summary>Advertise this identity</summary>
      <div className="stack">
        <p>Anyone can fetch your DID and public key history and link them to your provider. Peers may keep copies after withdrawal or expiry.</p>
        <p>Sign a separate public locator, then approve publication with your signing group and passkey. The locator expires in 10 minutes. Renew it manually to remain discoverable.</p>
        <label>History to publish
          <input type="file" accept="application/json,.json" disabled={busy} onChange={e=>{const f=e.target.files?.[0];void run(()=>choose(f))}}/>
        </label>
        <label className="witnessed-confirm"><input type="checkbox" disabled={busy||!history} checked={consent} onChange={e=>confirm(e.target.checked)}/>
          I want to make this DID and its history public.</label>
        <div><button className="btn primary" disabled={busy||!consent||!history} onClick={()=>run(publish)}>Review public locator</button></div>
      </div>
    </details>}
    {error&&<p role="alert">{error}</p>}
  </div>
}
