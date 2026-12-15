import {useEffect,useMemo,useState} from 'react'
import {ArrowRight,CheckCircle2,Copy,Download,Fingerprint,KeyRound,RefreshCw,ShieldCheck} from 'lucide-react'
import {type Bundle,verify} from '../../../packages/identity/index.ts'
import {resolve,fetchBundle} from '../../../packages/identity/resolver.ts'
import {pin} from './portable-pin'
import {api,command} from './session'
import {errorMessage} from './errors'
import PortableSetup from './PortableSetup'
import './identity.css'
import './portable.css'

type Item={bundle:Bundle,published:boolean}
type Mode=React.ComponentProps<typeof PortableSetup>['mode']
function remember(bundle:Bundle){
  const key=pin(bundle.did)
  const result=verify(bundle,localStorage.getItem(key)??undefined)
  localStorage.setItem(key,result.head)
  return result
}
function download(data:unknown,name:string){
  const a=document.createElement('a')
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)+'\n'],{type:'application/json'}))
  a.href=url
  a.download=name
  a.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}
function Document({bundle}:{bundle:Bundle}){
  const {document,keys,version,next,head}=useMemo(()=>verify(bundle),[bundle])
  return <section className="card stack">
    <div className="page-head"><h2>DID document</h2>
      <button className="btn small" onClick={()=>download(document,'did.json')}><Download size={15}/>Download document</button>
    </div>
    <pre tabIndex={0} aria-label="DID document JSON">{JSON.stringify(document,null,2)}</pre>
    <details>
      <summary>Key history · {version} {version===1?'event':'events'}</summary>
      <div className="stack">
        <div><h3>Latest event digest</h3><code>{head}</code></div>
        <div><h3>Next key commitment</h3><code>{next}</code></div>
        {bundle.events.map((entry,i)=><details key={i}>
          <summary>Version {i+1} · {i+1===version?'Active':'Retired'} · ML-DSA-65</summary>
          <pre>{JSON.stringify({publicKey:keys[i],event:JSON.parse(entry.raw),signature:entry.sig},null,2)}</pre>
        </details>)}
      </div>
    </details>
  </section>
}

function Inspect(){
  const [selected,set]=useState<Bundle>()
  const [error,report]=useState('')
  return <details className="card kel-inspect" onToggle={e=>{if(!e.currentTarget.open){set(undefined);report('')}}}>
    <summary>Verify someone’s public history</summary>
    <div className="stack">
      <p>Choose one or more public histories for the same DID. Files are checked on this device. Compare the identifier and latest event digest with the owner over a trusted channel.</p>
      <input aria-label="Histories to verify" type="file" multiple accept=".json" onChange={async e=>{
        const files=Array.from(e.currentTarget.files??[])
        e.currentTarget.value=''
        set(undefined);report('')
        try{
          if(!files.length||files.length>8||files.some(f=>f.size>1048576))throw Error('Choose 1–8 public files, up to 1 MiB each.')
          const histories:unknown[]=await Promise.all(files.map(async f=>JSON.parse(await f.text())))
          const {did}=verify(histories[0])
          const result=resolve(did,histories,localStorage.getItem(pin(did))??undefined)
          if(result.status==='conflicted'){report('Conflicting signed histories. Do not rely on either branch.');return}
          if(result.status!=='self-certified'||result.invalid)throw Error('Stale, unrelated or invalid history. Check the files.')
          set(result.bundle)
        }catch{ // Do not display parser errors that might quote an accidentally selected secret.
          report('Verification failed. Check for unrelated, stale or conflicting histories and use only public files.')
        }
      }}/>
      {error&&<p role="alert">{error}</p>}
      {selected&&<><p role="status">Valid history · Latest state unconfirmed</p><code>{selected.did}</code><Document bundle={selected}/></>}
    </div>
  </details>
}

function Announcement({did,head}:{did:string,head:string}){
  const [state,set]=useState<{online:boolean,announced:boolean}>()
  const [busy,pending]=useState(false)
  const [error,report]=useState('')
  useEffect(()=>{
    let active=true
    api('/api/network/status').then(value=>{
      if(active)set({online:value.enabled,announced:value.announced.includes(did)})
    }).catch(()=>{if(active)report('Unable to check discovery settings.')})
    return ()=>{active=false}
  },[did,head])
  async function change(){
    if(!state||busy)return
    pending(true);report('')
    try{
      const result=await command('/api/network/share',{did,head,enabled:!state.announced})
      set({...state,announced:result.enabled})
    }catch(e){report(errorMessage(e))}finally{pending(false)}
  }
  return <div className="stack did-key">
    <h3>Peer discovery</h3>
    {state&&<>
      <p>{state.announced?'This node is configured to advertise this DID and future public rotations. Other peers may retain and re-share copies after withdrawal.':'Announcing lets peers locate this public history using only your DID. This can reveal your network address and link your activity. Other peers may retain copies.'}</p>
      {!state.online&&<p>Discovery is offline. <a href="#/network">View node settings</a></p>}
      {(state.online||state.announced)&&<div><button className="btn" disabled={busy} onClick={change}>{state.announced?'Stop announcing':'Announce to network'}</button></div>}
    </>}
    {error&&<p role="alert">{error}</p>}
  </div>
}

function Active({item,start}:{item:Item,start:(m:Mode)=>void}){
  const {bundle,published}=item
  const {version,did,head}=useMemo(()=>verify(bundle),[bundle])
  const url=location.origin+'/kel/'+did.slice('did:zweb:solo:'.length)+'.json'
  const [checking,busy]=useState(false)
  const [status,show]=useState('')
  const [error,report]=useState('')
  const [copied,copy]=useState('')
  async function check(){
    busy(true);show('');report('')
    try{
      remember(bundle)
      if(published){
        const mirror=await fetchBundle(url,did)
        const result=resolve(did,[bundle,mirror],head)
        if(result.status!=='self-certified'||verify(mirror).head!==head)
          throw Error('The mirror and workspace disagree. Compare both histories before using this identity.')
      }
      show(published?'Verified locally · Mirror matches':'Verified locally · No public lookup needed')
    }catch(e){report(errorMessage(e))}finally{busy(false)}
  }
  return <>
    <section className="card stack">
      <div className="page-head">
        <div className="row"><span className="did-icon"><Fingerprint/></span><div><h2>did:zweb:solo</h2><p>ML-DSA-65 · Key version {version}</p></div></div>
        <span className="badge">{published?'Public mirror':'No public mirror here'}</span>
      </div>
      <div className="page-head did-id"><code>{did}</code><button className="btn small" onClick={async()=>{
        try{await navigator.clipboard.writeText(did);copy('Copied')}catch{copy('Select the DID to copy it.')}
      }}><Copy size={15}/>Copy DID</button><span role="status">{copied}</span></div>
      <div className="stack did-resolution">
        <div className="page-head"><h3 className="did-match"><CheckCircle2 size={17}/> Self-certified</h3>
          <button className="btn small" disabled={checking} onClick={check}><RefreshCw size={15}/>Check resolution</button></div>
        <p>Signatures and key commitments match. A newer event or another branch may exist elsewhere.</p>
        {published&&<><code>{url}</code>{location.hostname==='localhost'&&<p>Only reachable on this machine.</p>}</>}
        {status&&<p role="status">{status}</p>}{error&&<p role="alert">{error}</p>}
      </div>
      <div className="row">
        <button className="btn primary" onClick={()=>download(bundle,did.slice('did:zweb:solo:'.length)+'-history.json')}><Download size={16}/>Export history</button>
        <button className="btn" onClick={()=>start('rotate')} disabled={version>=128}><KeyRound size={16}/>Rotate key</button>
        <button className="btn" onClick={()=>start('mirror')}>{published?'Stop publishing':'Publish mirror'}</button>
      </div>
      {published&&<Announcement did={did} head={head}/>}
      <p>Share the public history for offline verification. <a href="#/security">Linked devices</a> share access to your workspace files. DID rotation still requires two separate shares from the latest DID backup. Save a fresh backup and three shares after each rotation.</p>
    </section>
    <Document bundle={bundle}/>
  </>
}

export default function Portable({user}:{user:{id:string}}){
  const [items,list]=useState<Item[]>()
  const [selected,select]=useState('')
  const [error,report]=useState('')
  const [stale,flag]=useState<string[]>([])
  const [mode,start]=useState<Mode>()
  const [attempt,retry]=useState(0)
  useEffect(()=>{
    let alive=true
    api('/api/portable/list').then(({items}: {items:Item[]})=>{
      if(!alive)return
      const blocked:string[]=[]
      for(const item of items){
        const {did}=verify(item.bundle)
        try{remember(item.bundle)}catch{blocked.push(did)}
      }
      flag(blocked)
      list(items);report('')
    }).catch(e=>{if(alive){list(undefined);report(errorMessage(e))}})
    return ()=>{alive=false}
  },[user.id,attempt])
  const active=items?.find(i=>i.bundle.did===selected)??items?.[0]
  function saved(item:Item){
    remember(item.bundle)
    list([item,...(items??[]).filter(i=>i.bundle.did!==item.bundle.did)])
    flag(stale.filter(id=>id!==item.bundle.did))
    select(item.bundle.did);start(undefined);report('')
  }
  return <div className="stack did-page kel">
    <div><div className="eyebrow">Hosted workspace</div><h1>Decentralized identity</h1>
      <p>This workspace stores signed histories for portable DIDs you add here. Your <a href="/">local wallet</a> manages its own DID and devices independently.</p>
    </div>
    {error?<div className="card stack"><p role="alert">{error}</p><button className="btn" onClick={()=>{report('');retry(n=>n+1)}}>Retry</button></div>
    :!items?<p role="status">Checking signed histories…</p>
    :mode?<PortableSetup key={mode} {...{known:items}} mode={mode} user={user} bundle={mode==='rotate'||mode==='mirror'?active?.bundle:undefined} published={active?.published??false} onSaved={saved} onCancel={()=>start(undefined)}/>
    :<>
      {items.length>1&&<label>Portable identity<select value={active?.bundle.did} onChange={e=>select(e.target.value)}>{items.map(({bundle})=><option key={bundle.did}>{bundle.did}</option>)}</select></label>}
      {active&&stale.includes(active.bundle.did)?<section className="card stack">
        <h2>History needs review</h2><code>{active.bundle.did}</code>
        <p role="alert">The workspace could not confirm continuity with this browser’s saved event. Check local storage and compare your latest exported history before importing it. Do not rotate from this copy.</p>
      </section>:active?<Active key={active.bundle.did+active.bundle.events.length+active.published} item={active} start={start}/>:null}
      <section className={'card stack '+(!active?'kel-intro':'')}>
        {!active&&<>
          <span className="did-icon"><Fingerprint size={27}/></span>
          <div><h2>Keep your identity when you change workspaces</h2>
            <p>A portable <strong>did:zweb:solo</strong> starts on this device. Anyone with your signed public history can verify it offline. You can change keys without changing your DID.</p></div>
          <div className="row"><ShieldCheck size={18}/><b>Recovery takes two of three shares</b></div>
          <p>Keep these shares separate from each other and from your account recovery kit. Your browser protects the signing key. This service sees your public history and receives no signing seed or shares.</p>
        </>}
        <div className="row">
          <button className="btn primary" onClick={()=>start('create')}>Create portable DID <ArrowRight size={16}/></button>
          <button className="btn" onClick={()=>start('attach')}>Import identity</button>
          <button className="btn" onClick={()=>start('recover')}>Recover identity</button>
        </div>
      </section>
      <Inspect/>
      <div className="kel-links"><a href="#/security">Passkeys</a><a href="#/federation">Exchange keys</a><a href="#/web-identity">Hosted did:web</a></div>
    </>}
  </div>
}
