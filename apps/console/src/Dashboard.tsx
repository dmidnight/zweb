import {ArrowRight,ChevronRight,FileCheck2,GitBranch,Landmark,Package,ShieldCheck,Bot,UserRound,Workflow,Check,FolderOpen,Network,Activity} from 'lucide-react'
import {available, type Actor, type CaseItem as CaseSummary} from '../../../packages/cases/index.ts'
import './dashboard.css'

type Gate={id:string,eligible:boolean,current?:boolean}
type ActivityEntry={body:{actor:string,seq:number,command:{type:string,caseId?:string,outcome?:string,action?:string}}}
const icons:Record<string,typeof FileCheck2>={permit:Landmark,release:GitBranch,purchase:Package}

type DashboardProps={
  state:{cases:{items:CaseSummary[]},actors:{id:string,name:string}[],actor:Actor & {name:string},events:ActivityEntry[],
    work:{missions:unknown[]},definitions:unknown[],governance:{version:number,name:string}},
  navigate:(page:string,id?:string)=>void
}
function Circuit(){
 return <div className="dash-art" aria-hidden="true">
 <svg viewBox="0 0 400 180" fill="none" width="400" height="180">
 <defs><pattern id="dots" width="16" height="16" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#80c6b4"/></pattern></defs>
 <rect width="400" height="180" fill="url(#dots)" opacity=".55"/>
 <g stroke="#64b6a1" strokeWidth="1.6">
 <path d="M0 90H220M85 38H125C170 38 143 90 190 90M85 142H125C170 142 143 90 190 90M228 90H400M227 90H247C302 90 262 33 318 33H400M227 90H247C302 90 262 147 318 147H400"/>
 </g>
 {[149,276,365].map(x=><circle key={x} cx={x} cy="90" r="3.5" fill="#22987e"/>)}
 {([[88,38,Bot],[88,142,UserRound],[217,90,Workflow],[327,90,ShieldCheck]] as const).map(([x,y,Icon],i)=>
 <g key={x+'-'+y} transform={'translate('+x+','+y+')'}>
 <rect x="-22" y="-20" width="44" height="44" rx="13" fill="#bfdfd5"/>
 <rect x="-22" y="-22" width="44" height="44" rx="13" fill={i===2?'#087768':'white'} stroke="#9bd2c1"/>
 <Icon x="-11" y="-11" width="22" height="22" stroke={i===2?'white':'#087768'}/>
 </g>)}
 </svg></div>
}
export default function Dashboard({state:s,navigate}:DashboardProps){
 const items=s.cases.items
 const events=s.events
 const actors=s.actors
 const open=items.filter(c=>c.status==='open')
 const ready=open.flatMap(c=>(available(s.cases,c.id,s) as Gate[]).filter(a=>a.eligible&&!a.current).map(a=>({c,a})))
 const stats:[string,number,typeof FileCheck2,string][]=[
 ['Open cases',open.length,FolderOpen,'cases'],['Missions',s.work.missions.length,Network,'work'],
 ['Processes',s.definitions.length,Workflow,'designer'],['Signed events',s.events.length,ShieldCheck,'evidence']
 ]
 const target=ready[0]
 return <div className="dash">
 <div className="page-head"><h1>Operations overview</h1><span className="badge">Constitution v{s.governance.version}</span></div>
 <section className="dash-hero">
 <div><div className="eyebrow">{target?'Ready for you':'Workspace'} · {s.actor.name}</div>
 <h2>{target?target.c.title:s.governance.name}</h2>
 <p>{target?'Next action · '+target.a.id.replaceAll('-',' ')+' · '+target.c.id:'Explore active cases or open a new one.'}</p>
 <button className="btn primary" onClick={()=>navigate('cases',target?.c.id)}>{target?'Review case':'View cases'} <ArrowRight size={16}/></button></div>
 <Circuit/>
 </section>
 <div className="dash-stats">{stats.map(([label,n,Icon,page])=><button key={page} className="card" onClick={()=>navigate(page)}><Icon size={19}/><div>{label}<strong>{n}</strong></div></button>)}</div>
 <div className="dash-grid">
 <section className="card"><div className="dash-title"><h2>Case progress</h2><button onClick={()=>navigate('cases')}>All cases <ArrowRight size={15}/></button></div>
 {!items.length&&<p>Open a case to track progress here.</p>}
 {items.slice(0,6).map(c=>{
 const Icon=icons[c.definition.object]||FileCheck2
 const n=c.definition.actions.filter(a=>c.facts[a.id]).length
 const total=c.definition.actions.length
 return <button className="dash-item" key={c.id} onClick={()=>navigate('cases',c.id)}>
 <span className={'dash-icon '+c.definition.object}><Icon size={18}/></span>
 <div><b>{c.title}</b><small>{c.id} · {c.status}</small></div>
 <div className="dash-progress"><small>{n} / {total} steps</small><div>{c.definition.actions.map((a,i)=><i key={a.id} className={i<n?'done':''}/>)}</div></div>
 <ChevronRight size={16}/></button>})}
 </section>
 <section className="card"><div className="dash-title"><h2>Recent activity</h2><button onClick={()=>navigate('evidence')}>Evidence <ArrowRight size={15}/></button></div>
 {events.slice(-5).reverse().map(({body:b})=>{
 const cmd=b.command, who=actors.find(a=>a.id===b.actor)
 return <button key={b.seq} className="dash-event" onClick={()=>navigate('evidence',String(b.seq))}>
 <span>{cmd.outcome==='accept'?<Check size={14}/>:<Activity size={14}/>}</span>
 <div><b>{(cmd.action||cmd.type).replace(/[.-]/g,' ')}</b><small>{who?.name||b.actor}{cmd.caseId?' · '+cmd.caseId:''}</small></div><small>#{b.seq}</small></button>})}
 </section>
 </div>
 </div>
}
