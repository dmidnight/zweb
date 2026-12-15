import {errorMessage} from './errors'
import './base.css'
import './home.css'
import {lazy,Suspense,useRef,useEffect,useState} from 'react'

import {Store,ScanFace,IdCard,Globe,FileSignature,HardDrive,Wallet,Bot,Truck,BookCheck,FolderInput,Layers,LayoutDashboard,FolderOpen,Workflow,Network,Landmark,KeyRound,CreditCard,Users,ShieldCheck,Menu,Plus,RefreshCw,Building2,ArrowRight,LogOut,ChevronRight} from 'lucide-react'
import {view} from '../../../packages/kernel/live.ts'
import {api,command,bind,ceremony,addDevice,checkpoint} from './session'
import Welcome,{Security} from './Wallet'
const Identity=lazy(()=>import('./Portable'))
const WebIdentity=lazy(()=>import('./Identity'))
const Credentials=lazy(()=>import('./Credentials'))
const Members=lazy(()=>import('./Members'))
const Work=lazy(()=>import('./Work'))
const Cases=lazy(()=>import('./Cases'))
const Designer=lazy(()=>import('./Designer'))
const Governance=lazy(()=>import('./Governance'))
const Evidence=lazy(()=>import('./Evidence'))

const Federation=lazy(()=>import('./Federation'))
const Founding=lazy(()=>import('./Founding'))
const Agents=lazy(()=>import('./Agents'))
const Vault=lazy(()=>import('./Vault'))
const Resources=lazy(()=>import('./Resources'))
const Adoption=lazy(()=>import('./Adoption'))
const Assurance=lazy(()=>import('./Assurance'))
const Migration=lazy(()=>import('./Migration'))
const Delivery=lazy(()=>import('./Delivery'))

const NodeNetwork=lazy(()=>import('./Network'))
const Storage=lazy(()=>import('./Storage'))
const Lease=lazy(()=>import('./Lease'))

const Treasuries=lazy(()=>import('./Treasuries'))
const Market=lazy(()=>import('./Market'))
const Proofs=lazy(()=>import('./Proofs'))
const pages={
 treasuries:['Provider vaults',Landmark,Treasuries],
 market:['Marketplace',Store,Market],
 proofs:['Private proofs',ScanFace,Proofs],
 network:['Discovery',Network,NodeNetwork],
 storage:['Private storage',HardDrive,Storage],
 lease:['Storage plan',Wallet,Lease],
 'web-identity':['Hosted identity',Globe,WebIdentity],
 identity:['DID & keys',IdCard,Identity],
 federation:['Exchange',Globe,Federation],
 founding:['Joint founding',FileSignature,Founding],
 agents:['Agents',Bot,Agents],
 vault:['Evidence vault',HardDrive,Vault],
 resources:['Treasury',Wallet,Resources],
 adoption:['Handover',FolderInput,Adoption],
 assurance:['Assurance',BookCheck,Assurance],
 migration:['Process packages',Layers,Migration],
 delivery:['Delivery',Truck,Delivery],

 home:['My workspace',LayoutDashboard,Home],credentials:['Credentials',CreditCard,Credentials],security:['Passkeys',KeyRound,Security],
 cases:['Cases',FolderOpen,Cases],work:['Missions',Network,Work],designer:['Process studio',Workflow,Designer],
 governance:['Governance',Landmark,Governance],members:['Members',Users,Members],evidence:['Evidence',ShieldCheck,Evidence]
} as const
type Route=keyof typeof pages
type User=React.ComponentProps<typeof Security>['user']
type Session={user:User|null,ollamaEnabled:boolean}
type Summary={realm:string,name:string,roles:string[]}
type Workspace=React.ComponentProps<typeof Members>['workspace']&{book:Parameters<typeof view>[0]}
type HomeProps={user:User,items:Summary[],open:(realm:string)=>Promise<void>,created:(next:unknown)=>Promise<void>,navigate:typeof navigate}
function isRoute(id:string):id is Route{return Object.hasOwn(pages,id)}
function navigate(page:string,id?:string){location.hash='/'+page+(id?'/'+encodeURIComponent(id):'')}
function WorkspaceIdentity({user}:{user:User}){
 const [state,show]=useState('Checking identities in this workspace…')
 useEffect(()=>{
   const controller=new AbortController()
   async function load(){
     const {items}=await api('/api/portable/list')
     if(controller.signal.aborted)return
     if(!items.length){
       show('Create, import or recover a portable identity here.')
       return
     }
     const {verify}=await import('../../../packages/identity/index.ts')
     const first=verify(items[0].bundle)
     if(!controller.signal.aborted)show(items.length>1
       ? items.length+' portable identities · Manage keys and recovery'
       : first.did+' · Key version '+first.version)

   }
   load().catch(()=>{if(!controller.signal.aborted)show('Unable to check your DID. Open to retry.')})
   return ()=>controller.abort()
 },[user])
 return <button className="card hub-identity" onClick={()=>navigate('identity')}>
   <IdCard aria-hidden="true"/><span><b>Decentralized identity (DID)</b><small>{state}</small></span><ChevronRight aria-hidden="true"/>
 </button>
}
function Home({user,items,open,created,navigate}:HomeProps){
 const [solo,enableSolo]=useState(false)
 const [mode,set]=useState(''),[value,edit]=useState(''),[invite,preview]=useState<Summary|null>(null),[error,report]=useState(''),[busy,pending]=useState(false)
 function choose(m:string){set(m);enableSolo(false);edit('');preview(null);report('')}
 async function submit(e:React.FormEvent<HTMLFormElement>){
   e.preventDefault()
   if(busy)return
   pending(true);report('')
   try{
     const token=value.trim()
     if(mode==='join'&&!invite)preview(await api('/api/org/preview',{token}))
     else await created(await command('/api/org/'+mode,mode==='create'?{name:token,...(solo?{selfManaged:true}:{})}:{token}))
   }catch(e){report(errorMessage(e))}finally{pending(false)}
 }
 return <div className="stack hub">
  <div><div className="eyebrow">Hosted workspace</div><h1>{user.name}</h1>
   <p className="muted">You’re signed in at {location.host}. Your <a href="/">local wallet</a> has its own keys and devices.</p>
  </div>
  <div className="hub-links">
   <WorkspaceIdentity user={user}/>
   <button className="card" onClick={()=>navigate('market')}><Store/><span><b>Credential marketplace</b><small>Find an issuer or publish an offer</small></span><ChevronRight/></button>
   <button className="card" onClick={()=>navigate('storage')}><HardDrive/><span><b>Private storage</b><small>Manage your encrypted files</small></span><ChevronRight/></button>
   <button className="card" onClick={()=>navigate('network')}><Network/><span><b>Discovery</b><small>Resolve a public DID through peers</small></span><ChevronRight/></button>
   <button className="card" onClick={()=>navigate('credentials')}><CreditCard/><span><b>Credentials</b><small>Request, verify and export credentials</small></span><ChevronRight/></button>
   <button className={'card'+(user.passkeys===1?' wl-suggest':'')} onClick={()=>navigate('security')}><KeyRound/><span><b>{user.passkeys===1?'Set up another device':user.passkeys+' passkeys'}</b><small>{user.passkeys===1?'Link another browser or app to this workspace':'Manage workspace passkeys and devices'}</small></span><ChevronRight/></button>
  </div>
  <section className="card hub-orgs">
   <div className="page-head"><h2>Organizations</h2><div className="row"><button className="btn" onClick={()=>choose('join')}>Join with code</button><button className="btn" onClick={()=>navigate('founding')}>Found together</button><button className="btn primary" onClick={()=>choose('create')}><Plus size={16}/>New organization</button></div></div>
   {mode?<form className="stack" onSubmit={submit}>
    <label>{mode==='create'?'Organization name':'Invitation code'}<input required autoFocus autoComplete="off" value={value} type={mode==='create'?'text':'password'} minLength={3} maxLength={90} onChange={e=>{edit(e.target.value);preview(null)}}/></label>
    {mode==='create'?<p>You will sign as the sole founder and owner. Members can read the entire organization history. Independent approvals require additional people.</p>:invite&&<p>Join <b>{invite.name}</b> with roles {invite.roles.join(', ')}. Your name and workspace account ID will appear in its signed history.</p>}
    {mode==='create'&&<label className="row"><input type="checkbox" checked={solo} onChange={e=>enableSolo(e.target.checked)}/>Allow first-party approval for my own low-risk internal note processes while I am the sole member.</label>}
    {error&&<p role="alert">{error}</p>}
    <div className="row"><button disabled={busy} className="btn primary">{mode==='create'?'Sign and create':invite?'Sign and join':'Review invitation'}</button><button className="btn" type="button" disabled={busy} onClick={()=>choose('')}>Cancel</button></div>
   </form>:!items.length&&<div className="hub-empty"><Building2 size={28}/><h3>No organizations yet</h3><p>Create one to define processes and invite collaborators, or join with a code.</p></div>}
   {items.map(w=><button key={w.realm} className="hub-line" onClick={()=>open(w.realm)}><Building2 size={19}/><span><b>{w.name}</b><small>{w.roles.includes('owner')?'Owner':'Member'} · {w.realm.slice(0,8)}</small></span><ArrowRight size={16}/></button>)}
  </section>
 </div>
}
function Shell(){
 const [account,update]=useState<Session|null>(null),[items,list]=useState<Summary[]>([]),[w,select]=useState<Workspace>()
 const [route,setRoute]=useState(location.hash),[drawer,show]=useState(false),[error,report]=useState('')
 const epoch=useRef(0)
 const nav=useRef<HTMLElement>(null), toggle=useRef<HTMLButtonElement>(null), main=useRef<HTMLElement>(null)
 useEffect(()=>{
   if(!drawer)return
   const close=(e:KeyboardEvent)=>{
     if(e.key==='Escape'){show(false);requestAnimationFrame(()=>toggle.current?.focus())}
   }
   const resize=()=>{if(innerWidth>960)show(false)}
   nav.current?.querySelector<HTMLButtonElement>('button[aria-current=page]')?.focus()
   addEventListener('keydown',close);addEventListener('resize',resize)
   return ()=>{removeEventListener('keydown',close);removeEventListener('resize',resize)}
 },[drawer])
 useEffect(()=>{if(route)main.current?.focus({preventScroll:true})},[route])
 const user=account?.user
 useEffect(()=>{
   if(!user)return
   const guard=()=>{if(!document.hidden)api('/api/session').catch(()=>{})}
   const changed=(e:StorageEvent)=>{if(e.key==='web5.session.changed')location.replace('/workspace/')}
   const timer=setInterval(guard,60000)
   addEventListener('storage',changed)
   document.addEventListener('visibilitychange',guard)
   return ()=>{clearInterval(timer);removeEventListener('storage',changed);document.removeEventListener('visibilitychange',guard)}
 },[user?.id])
 async function init(){
   const session=await api('/api/session')
   bind(session.user?.id||'',session.user?.witnessed)
   if(session.user)list((await api('/api/org/list')).items)
   update(session)
 }
 useEffect(()=>{
   init().catch(e=>report(e.message))
   const change=()=>{setRoute(location.hash);show(false);report('');scrollTo(0,0)}
   const restore=(e:PageTransitionEvent)=>{if(e.persisted)location.reload()}
   addEventListener('hashchange',change);addEventListener('pageshow',restore)
   return ()=>{removeEventListener('hashchange',change);removeEventListener('pageshow',restore)}
 },[])
 async function signedIn(){
   localStorage.setItem('web5.session.changed',crypto.randomUUID())
   navigate('home')
   await init()
 }
 async function authenticate(kind:string,name?:string,attachment?:AuthenticatorAttachment){
   await ceremony(kind,{name},attachment)
   await signedIn()
 }
 if(!account)return <main className="w5-body">{error||'Opening workspace…'} {error&&<><button className="btn" onClick={()=>location.reload()}>Retry</button> <a href="/">Back to wallet</a></>}</main>
 if(!user)return <Welcome enroll={(name,attachment)=>authenticate('register',name,attachment)} login={()=>authenticate('login')} signedIn={signedIn}/>
 async function logout(){await api('/api/auth/logout');bind('');localStorage.setItem('web5.session.changed',crypto.randomUUID());location.replace('/workspace/')}
 async function refresh(){
   const at=epoch.current
   if(w){
    try{
     const fresh=await api('/api/org/read',{realm:w.realm})
     if(at!==epoch.current)return
     select(checkpoint(fresh))
    }catch(e){
     if(at===epoch.current&&e instanceof Error&&'status' in e&&(e.status===403||e.status===404)){select(undefined);navigate('home');await init()}
     throw e
    }
   }
   await init()
 }
 async function open(realm:string){
   const at=++epoch.current
   try{
    const next=checkpoint(await api('/api/org/read',{realm}))
    if(at===epoch.current){select(next);navigate('members')}
   }catch(e){report(errorMessage(e))}
 }
 async function created(next:unknown){
   if(!next||typeof next!=='object'||!('realm' in next)||typeof next.realm!=='string'||!('book' in next))throw Error('Invalid organization response.')
   const at=++epoch.current
   select(checkpoint(next as Workspace))
   navigate('members')
   // A slow list refresh must never redirect a user who has already moved on.
   try{
     const updated=await api('/api/org/list')
     if(at===epoch.current)list(updated.items)
   }catch(e){if(at===epoch.current)report(errorMessage(e))}
 }
 function named<T extends {name?:string,id:string}>(actor:T){
   return {...actor,name:actor.name??actor.id}
 }
 const project=(book:Workspace['book'])=>{
   const state=view(book,user.id)
   return {...state,actor:named(state.actor),actors:state.actors.map(named),
     governance:{...state.governance,actors:state.governance.actors.map(named)},
     ollamaEnabled:account.ollamaEnabled}
 }
 async function send(cmd:unknown){
   if(!w||!cmd||typeof cmd!=='object'||!('type' in cmd)||typeof cmd.type!=='string'||cmd.type.startsWith('session.'))throw Error('Unavailable for this account.')
   const at=epoch.current
   const next=await command('/api/org/command',{realm:w.realm,head:w.book.head,id:crypto.randomUUID(),cmd})
   if(at!==epoch.current)throw Error('The command was recorded in the previous organization.')
   select(checkpoint(next))
   return project(next.book)
 }
 const key=route.split('/')[1]
 const personal=['home','identity','network','storage','lease','market','treasuries','proofs','credentials','federation','founding','security'] as const
 const isPersonal=(id:Route):id is typeof personal[number]| 'web-identity'=>id==='web-identity'||personal.some(route=>id===route)
 const current=isRoute(key)&&(w||isPersonal(key))?key:'home'
 const title=pages[current][0]
 const renderPage=()=>{
   const shared={user,navigate,command,api,refresh}
   if(isPersonal(current)){
     const Page=pages[current][2]
     const removePasskey=async(fingerprint:string)=>{
       await command('/api/auth/remove',{fingerprint})
       bind('')
       localStorage.setItem('web5.session.changed',crypto.randomUUID())
       location.replace('/workspace/')
     }
     const addPasskey=async()=>{await addDevice();await init()}
     return <Page key={current+user.id} {...shared} {...{items,open,created,logout,removePasskey,addPasskey}}/>
   }
   if(!w)throw Error('Select a workspace first.')
   const Page=pages[current][2]
   return <Page key={w.realm+current} {...shared} {...{send,workspace:w,book:w.book,state:project(w.book)}}/>
 }
 function group(name:string,ids:readonly Route[]){
  return <div className="w5-group"><div className="eyebrow">{name}</div>{ids.map(id=>{
   const [label,Icon]=pages[id]
   return <button key={id} aria-current={id===current?'page':undefined} onClick={()=>{navigate(id);show(false);if(drawer)requestAnimationFrame(()=>main.current?.focus())}}><Icon size={18}/>{label}</button>
  })}</div>
 }
 return <div className="w5-shell">
  {drawer&&<button className="w5-shade" aria-label="Close navigation" onClick={()=>show(false)}/>}
  <aside id="wallet-nav" ref={nav} aria-label="Workspace navigation" className={'w5-nav '+(drawer?'shown':'')}>
    <a className="w5-brand" href="/"><img src="/mark.svg" width="32" alt=""/>Back to wallet</a>
    {group('Hosted workspace',personal)}
    {w&&<>
     {group(w.name,['cases','work','designer','agents','delivery'])}
     {group('Administration',['members','governance','resources','migration','adoption'])}
     {group('Records',['vault','evidence','assurance'])}
    </>}
    <button className="w5-foot" onClick={()=>logout().catch(e=>report(e.message))}><LogOut size={16}/>Sign out</button>
  </aside>
  <div inert={drawer} className="w5-content">
   <header className="w5-bar">
    <button aria-label="Navigation" ref={toggle} aria-expanded={drawer} aria-controls="wallet-nav" className="w5-mobile" onClick={()=>show(true)}><Menu size={21}/></button>
    <div className="w5-crumb"><span>{isPersonal(current)?'Hosted workspace':w?.name} &nbsp; / &nbsp; </span>{title}</div>
    <button aria-label="Refresh" onClick={()=>refresh().then(()=>report('')).catch(e=>report(e.message))}><RefreshCw size={16}/></button>
    <button className="w5-who" onClick={()=>navigate('security')}><span className="w5-avatar">{user.name.slice(0,1).toUpperCase()}</span>{user.name}</button>
   </header>
   <main ref={main} tabIndex={-1} className="w5-body">
    {error&&<p role="alert">{error}</p>}
    <Suspense fallback={<p role="status">Opening {title}…</p>}>{renderPage()}</Suspense>
   </main>
  </div>
 </div>
}
export default Shell
