import {useEffect,useState,type FormEvent} from 'react'
import {CheckCircle2, Download, Network as NodeIcon, RefreshCw, Search} from 'lucide-react'
import {verify,type Bundle} from '../../../packages/identity/index.ts'
import {resolve} from '../../../packages/identity/resolver.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {pin} from './portable-pin'
import {api} from './session'
import {errorMessage} from './errors'
import './network.css'

type NodeInfo={
  enabled:boolean, peerId?:string,addresses?:string[],connections?:number,
  mode?:string,providing?:number,replicas?:number,peerStoreHealthy?:boolean
}
type Verified={bundle:Bundle,providers:number,headProviders:number,state:ReturnType<typeof verify>,pinned:boolean}

function exportHistory(bundle:Bundle){
  const url=URL.createObjectURL(new Blob([JSON.stringify(bundle)+'\n'],{type:'application/json'}))
  const link=document.createElement('a')
  link.href=url
  link.download=bundle.did.slice('did:zweb:solo:'.length)+'-history.json'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

function Lookup({userId}:{userId:string}){
  const [busy,setBusy]=useState(false)
  const [result,setResult]=useState<Verified>()
  const [error,setError]=useState('')
  async function lookup(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(busy)return
    const fields=new FormData(e.currentTarget)
    const did=String(fields.get('did')).trim()
    const digest=String(fields.get('digest')).trim()
    setBusy(true);setError('');setResult(undefined)
    try{
      if(!/^did:zweb:solo:I[A-P][A-Za-z0-9_-]{42}$/.test(did))throw Error('Enter a complete did:zweb:solo identifier with a SHA-256 inception digest.')
      if(digest&&!/^I[A-P][A-Za-z0-9_-]{42}$/.test(digest))throw Error('Use the 44-character event digest beginning with I.')
      const key='zweb.lookup/'+hash([userId,did])
      // Keep untrusted discoveries separate from the controller’s own pins.
      const prior=localStorage.getItem(key)
      const response:{bundle:unknown,providers:number,headProviders:number,status?:string}=await api('/api/network/resolve',{did,...(prior?{pin:prior}:{})})
      if(response.status==='conflicted')throw Error('Conflicting signed histories. Confirm the latest event with the controller.')
      if(!Number.isSafeInteger(response.providers)||response.providers<0||!Number.isSafeInteger(response.headProviders)||response.headProviders<0||response.headProviders>response.providers)throw Error('Invalid provider response.')
      const selected=resolve(did,[response.bundle],prior??undefined)
      if(selected.status!=='self-certified')throw Error('Could not verify this history. It may be stale, unrelated or inconsistent.')
      const {bundle}=selected
      const state=verify(bundle,digest||undefined)
      // Check again after the network round trip in case a different tab advanced.
      const own=localStorage.getItem(pin(did))
      const latest=localStorage.getItem(key)
      if(own)verify(bundle,own)
      if(latest&&latest!==prior)verify(bundle,latest)
      localStorage.setItem(key,state.head)
      setResult({bundle,state,providers:response.providers,headProviders:response.headProviders,pinned:!!(digest||prior||own||latest)})
    }catch(e){setError(errorMessage(e))}
    finally{setBusy(false)}
  }
  return <>
    <form className="card stack" onSubmit={lookup} autoComplete="off" onChange={()=>{setError('');setResult(undefined)}}>
      <h2>Find a public identity</h2>
      <label>Public DID<input name="did" required disabled={busy} placeholder="did:zweb:solo:I…" autoCapitalize="none" spellCheck={false}/></label>
      <label>Trusted event digest<input name="digest" disabled={busy} placeholder="Optional · from a previous verification" autoCapitalize="none" spellCheck={false}/></label>
      <p>The node and other peers may learn which DID you request. This browser retains the latest verified digest for future checks. A trusted digest you enter is checked locally.</p>
      <div><button type="submit" className="btn primary" disabled={busy}><Search size={16}/>{busy?'Looking for providers…':'Resolve DID'}</button></div>
      {error&&<p role="alert">{error}</p>}
    </form>
    {result&&<section className="card stack">
      <div className="page-head">
        <h2 className="net-success" role="status"><CheckCircle2 size={18}/> Verified locally</h2>
        <button className="btn small" onClick={()=>exportHistory(result.bundle)}><Download size={15}/>Export history</button>
      </div>
      <div><h3>Key version {result.state.version} · {result.headProviders} {result.headProviders===1?'peer':'peers'} returned this version</h3>
        <code>{result.state.did}</code></div>
      {!result.headProviders&&<p role="status">Showing a local copy. No remote peer returned this version.</p>}
      {result.providers>result.headProviders&&<p>{result.providers-result.headProviders===1?'One peer returned an older version.':(result.providers-result.headProviders)+' peers returned older versions.'}</p>}
      <div><strong>Latest observed event</strong><code>{result.state.head}</code></div>
      <p>{result.pinned?'The history includes the expected event.':'First lookup. Compare this digest with the controller independently.'} Signatures establish key succession. Other peers could have newer or conflicting events.</p>
      <h3>DID document</h3>
      <pre tabIndex={0} aria-label="Resolved DID document">{JSON.stringify(result.state.document,null,2)}</pre>
    </section>}
  </>
}

export default function Network({user}:{user:{id:string}}){
  const [info,setInfo]=useState<NodeInfo>()
  const [attempt,retry]=useState(0)
  const [error,setError]=useState('')
  const [loading,setLoading]=useState(true)
  useEffect(()=>{
    let active=true
    setLoading(true);setError('')
    api('/api/network/status').then((data:NodeInfo)=>{if(active)setInfo(data)})
      .catch(e=>{if(active){setError(errorMessage(e));setInfo(undefined)}})
      .finally(()=>{if(active)setLoading(false)})
    return ()=>{active=false}
  },[attempt,user.id])
  return <div className="net-view stack">
    <div className="page-head">
      <div><div className="eyebrow">Hosted workspace</div><h1>Discovery network</h1></div>
      <button className="btn small" onClick={()=>retry(n=>n+1)} disabled={loading}><RefreshCw size={15}/>Refresh node</button>
    </div>
    {error&&<p role="alert">{error}</p>}
    {loading&&!info&&<p role="status">Checking node…</p>}
    {info&&<section className="card stack">
      <div className="page-head"><div className="row"><span className="net-icon"><NodeIcon size={21}/></span>
        <h2>{info.enabled?'Discovery node':'Discovery is off'}</h2></div>
        {info.enabled&&<span className="badge">{info.mode} · libp2p</span>}
      </div>
      {info.enabled?<><dl>
        <div><dt>Connections</dt><dd>{info.connections??'—'}</dd></div>
        <div><dt>Providing</dt><dd>{info.providing??'—'}</dd></div>
        <div><dt>Replicas</dt><dd>{info.replicas??'—'}</dd></div>
      </dl>
      {info.peerStoreHealthy===false&&<p role="alert">Could not save peer addresses. Check the node's storage before restarting.</p>}
      {!info.connections&&<p>There are no active peer connections. Remote results depend on reachable bootstrap peers and providers.</p>}
      <details><summary>Peer ID and listening addresses</summary>
        <code>{info.peerId}</code>{info.addresses?.map(a=><code key={a}>{a}</code>)}
        <p>A listening address alone does not establish public reachability.</p>
      </details></>:<p>This node is not participating in peer discovery. You can still verify a signed history in <a href="#/identity">DID &amp; keys</a>.</p>}
      <details><summary>How to connect a node</summary><p>Run the node with <code>ZWEB_NETWORK=1</code>. Set <code>ZWEB_BOOTSTRAP</code> to the comma-separated multiaddresses of trusted starting peers, including their peer IDs. Choose the same <code>ZWEB_OVERLAY</code> as your peers.</p>
      <p>This standalone Kademlia network finds providers in the connected overlay. A public identity needs at least one reachable copy. Private histories stay unannounced. Opt into network discovery in <a href="#/identity">DID &amp; keys</a> only if others may retain copies.</p></details>
    </section>}
    {info?.enabled&&<Lookup key={user.id} userId={user.id}/>}
    <div className="net-links"><a href="#/identity">DID &amp; keys</a><a href="#/storage">Encrypted storage</a><a href="#/lease">Storage plan</a></div>
  </div>
}
