import {useEffect, useId, useRef, useState} from 'react'
import {Bot, Cpu, GitFork, Plus, Table2, Trash2, UserRound, X} from 'lucide-react'
import './process-editor.css'

type Kind = 'person' | 'agent' | 'system'
type Action = {
  id: string
  role: string
  kind: Kind
  requires: string[]
  independentOf: string[]
  evidence: string[]
  effect?: string
}
type Definition = {profile:'process/1',object:string, objective:string, actions:Action[]}
type Props = {
  live?: boolean
  firstParty?: boolean
  effects?: string[]
  value: Definition
  onChange: (definition:Definition) => void
  actors?: {roles:string[],kind:string,name:string}[]
  readOnly?: boolean
}
const kinds = {person: UserRound, agent: Bot, system: Cpu}
const syntax = /^(?!(?:constructor|prototype)$)[a-z][a-z0-9-]{0,62}$/
const help = 'Start with a lowercase letter. Use lowercase letters, digits and hyphens. The names constructor and prototype are reserved.'
const display = (id:string) => (id || 'Untitled').replaceAll('-', ' ').replace(/^./, c=>c.toUpperCase())
const format = (s:string)=>s.toLowerCase().replaceAll(' ','-')
const WIDTH = 162, HEIGHT = 66, STRIDE = WIDTH + 16, STEP = HEIGHT + 41

function layout(actions:Action[]) {
  const byId = new Map(actions.map((a,i)=>[a.id,i]))
  const ancestors = actions.map(()=>new Set<string>())
  const levels = actions.map(()=>-1)
  const rows:number[][]=[]
  const pending = new Set(actions.map((_,i)=>i))
  while (pending.size) {
    let progress=false
    for(const i of pending) {
      const parents = actions[i].requires.map(id=>byId.get(id)).filter((j):j is number=>j!==undefined)
      if(parents.some(j=>pending.has(j))) continue
      for (const p of parents) {
        ancestors[i].add(actions[p].id)
        ancestors[p].forEach(id=>ancestors[i].add(id))
      }
      const level = Math.max(-1,...parents.map(p=>levels[p]))+1
      levels[i]=level
      ;(rows[level]??=[]).push(i)
      pending.delete(i)
      progress=true
    }
    if (!progress) break
  }
  const width = Math.max(1,...rows.map(r=>r.length))*STRIDE+24
  const height = Math.max(1,rows.length)*STEP+8
  const position:{x:number,y:number}[]=[]
  rows.forEach((row,n)=>row.forEach((i,k)=>{
    position[i]={x:width/2 + (k-(row.length-1)/2)*STRIDE, y:24+n*STEP}
  }))
  function link(from:string,i:number){
    const j=byId.get(from)
    if (j===undefined || pending.size) return ''
    const a=position[j], b=position[i]
    const y=a.y+HEIGHT
    if (b.y-a.y===STEP)
      return `M${a.x},${y} C ${a.x},${y+20} ${b.x},${b.y-20} ${b.x},${b.y}`
    const lane=a.x < width/2 ? 6 : width-6
    return `M${a.x},${y} V${y+17} H${lane} V${b.y-17} H${b.x} V${b.y}`
  }
  return {width,height,position,ancestors,link,cyclic:pending.size>0}
}

export default function ProcessEditor({value,onChange,actors=[],firstParty=false,effects=[],live=false,readOnly=false}:Props){
  const {actions} = value
  const [selected,setSelected]=useState(0)
  const [table,setTable]=useState(false)
  const [confirm,setConfirm]=useState(false)
  const [error,setError]=useState('')
  const roleList=useId()
  const nameField=useRef<HTMLInputElement>(null)
  const pane=useRef<HTMLDivElement>(null)
  const view=useRef<HTMLDivElement>(null)
  const index = Math.max(0,Math.min(selected,actions.length-1))
  const active = actions[index]
  const graph=layout(actions)
  const viewTable=table||graph.cyclic
  const governed=live&&value.object==='process-change'
  const predecessor=governed&&({compare:'revise',simulate:'compare',review:'simulate',approve:'review',activate:'approve'})[active?.id]
  const roles=[...new Set(actors.filter(a=>a.kind===active?.kind).flatMap(a=>a.roles))].sort()
  const matches=actors.filter(a=>a.kind===active?.kind && a.roles.includes(active?.role))
  const change = (next:Action[])=>onChange({...value,actions:next})
  const edit = (patch:Partial<Action>)=>change(actions.map((a,i)=>i===index?{...a,...patch}:a))
  function choose(i:number){
    setSelected(i); setConfirm(false); setError('')
  }
  useEffect(()=>{choose(0)},[value.object])

  useEffect(()=>{
    if(pane.current) pane.current.scrollTop=0
  },[index])
  useEffect(()=>{
    const container=view.current
    const target=container?.querySelector('.dpe-node[aria-pressed=true], tr[data-current=true]')
    if(!target || !container) return
    const frame=container.getBoundingClientRect()
    const node=target.getBoundingClientRect()
    if(node.bottom>frame.bottom || node.top<frame.top)
      container.scrollTop+=node.top-frame.top+(node.height-frame.height)/2
    if(node.right>frame.right || node.left<frame.left)
      container.scrollLeft+=node.left-frame.left+(node.width-frame.width)/2
  },[index,viewTable,graph.width,graph.height])

  function add(){
    let n=actions.length+1
    while(actions.some(a=>a.id==='action-'+n)) n++
    const person=actors.find(a=>a.kind==='person' && a.roles.length)
    const action:Action={id:'action-'+n,role:firstParty?'member':person?.roles[0]??'owner',kind:'person',requires:active?[active.id]:[],independentOf:[],evidence:[firstParty?'note':'receipt']}
    change([...actions,action])
    choose(actions.length)
    requestAnimationFrame(()=>{nameField.current?.focus(); nameField.current?.select()})
  }
  function remove(){
    change(actions.filter((_,i)=>i!==index).map(a=>({...a,
      requires:a.requires.filter(id=>id!==active.id),
      independentOf:a.independentOf.filter(id=>id!==active.id)
    })))
    choose(Math.max(0,index-1))
  }
  function rename(id:string){
    if(actions.some((a,i)=>i!==index && a.id===id)){
      setError('That action ID is already in use.');return
    }
    setError('')
    const replace=(old:string)=>old===active.id?id:old
    change(actions.map((a,i)=>i===index?{...a,id}:{...a,
      requires:a.requires.map(replace), independentOf:a.independentOf.map(replace)
    }))
  }
  function toggle(key:'requires'|'independentOf',id:string) {
    const list=active[key]
    edit({[key]:list.includes(id)?list.filter(x=>x!==id):[...list,id]})
  }
  function setEffect(effect:string) {
    if(effect) return edit({effect})
    const copy={...active}
    delete copy.effect
    change(actions.map((a,i)=>i===index?copy:a))
  }
  const broken=actions.findIndex((a,i)=>a.independentOf.some(id=>!graph.ancestors[i].has(id)))
  const title = 'Action '+(index+1)+' of '+actions.length
  return <section className="dpe-editor" aria-label="Process editor">
    <label className="dpe-objective">
      <span>Objective</span>
      <textarea maxLength={2000} value={value.objective} readOnly={readOnly} rows={2}
        onChange={e=>onChange({...value,objective:e.target.value})} />
    </label>
    <div className="dpe-toolbar">
      <div className="dpe-modes" role="group" aria-label="View">
        <button type="button" disabled={graph.cyclic} aria-pressed={!viewTable} onClick={()=>setTable(false)}><GitFork size={15}/>Graph</button>
        <button type="button" aria-pressed={viewTable} onClick={()=>setTable(true)}><Table2 size={15}/>Table</button>
      </div>
      {!governed&&!readOnly&&<button type="button" disabled={actions.length>=48} onClick={add} className="dpe-add"><Plus size={15}/> Add action</button>}
    </div>
    {graph.cyclic?<p role="alert" className="dpe-alert">A loop prevents this graph from running. Remove a prerequisite to break the cycle.</p>
      :broken>=0&&<p role="alert" className="dpe-alert">Check independence for <button type="button" onClick={()=>choose(broken)}>{display(actions[broken].id)}</button>. A referenced action is no longer upstream.</p>}
    <div className="dpe-columns">
      <div ref={view} className={'dpe-view'+(viewTable?'':' dpe-canvas')} tabIndex={0} role="region" aria-label="Process actions">
        {viewTable?<table className="dpe-table">
          <thead><tr><th>Action</th><th>Role</th><th>Requires</th></tr></thead>
          <tbody>{actions.map((a,i)=><tr key={i} data-current={index===i}>
            <td><button type="button" aria-pressed={index===i} onClick={()=>choose(i)}>{display(a.id)}</button></td>
            <td>{a.role}<small>{a.kind}</small></td><td>{a.requires.map(display).join(', ')||'None'}</td>
          </tr>)}</tbody>
        </table>:<div className="dpe-flow" style={{width:graph.width,height:graph.height}}>
          <svg width={graph.width} height={graph.height} aria-hidden="true">
            {actions.flatMap((a,i)=>a.requires.map(id=>
              <path key={i+'-'+id} d={graph.link(id,i)} className={index===i||id===active.id?'dpe-linked':''} />
            ))}
          </svg>
          {actions.map((a,i)=>{
            const Icon=kinds[a.kind]??UserRound
            const {x,y}=graph.position[i]
            return <button type="button" key={i} className="dpe-node" aria-pressed={i===index}
              aria-label={`${display(a.id)}, ${a.kind}, role ${a.role}, requires ${a.requires.join(', ')||'nothing'}`}
              title={a.id+' · '+a.role} onClick={()=>choose(i)}
              style={{left:x-WIDTH/2,top:y,width:WIDTH,height:HEIGHT}}>
              {a.requires.length>0 && <span className="dpe-port"/>}
              <span className={'dpe-icon dpe-'+a.kind}><Icon size={16}/></span>
              <span className="dpe-name"><strong>{display(a.id)}</strong><small>{a.role}</small></span>
              {actions.some(b=>b.requires.includes(a.id)) && <span className="dpe-port dpe-bottom"/>}
            </button>
          })}
          {!actions.length&&<span className="dpe-empty">Add the first action.</span>}
        </div>}
      </div>
      {active&&<div ref={pane} className="dpe-pane">
        <div className="dpe-heading">
          <strong aria-live="polite">{title}</strong>
          {!governed&&!readOnly&&actions.length>1&&<button type="button" aria-label="Remove action" title="Remove action" onClick={()=>setConfirm(!confirm)}><Trash2 size={15}/></button>}
        </div>
        {confirm&&!readOnly&&<div className="dpe-confirm" role="alert">
          Remove {display(active.id)} and all references to it?
          <div><button type="button" onClick={()=>setConfirm(false)}>Cancel</button><button type="button" onClick={remove}>Remove</button></div>
        </div>}
        <fieldset className="dpe-fields" disabled={readOnly}>
          <label>Action ID<input disabled={governed} ref={nameField} maxLength={63} value={active.id} onChange={e=>rename(format(e.target.value))} aria-invalid={!syntax.test(active.id)} /></label>
          {(error||!syntax.test(active.id))&&<small className="dpe-error" role="alert">{error||help}</small>}
          <div className="dpe-pair">
            <label>Actor<select disabled={governed||firstParty} value={active.kind} onChange={e=>edit({kind:e.target.value as Kind})}>
              <option value="person">Person</option><option value="agent">Agent</option><option value="system">System</option>
            </select></label>
            <label>Role<input disabled={governed||firstParty} maxLength={63} value={active.role} list={roleList} aria-invalid={!syntax.test(active.role)}
              onChange={e=>edit({role:format(e.target.value)})}/></label>
          </div>
          <datalist id={roleList}>{roles.map(r=><option key={r} value={r}/>)}</datalist>
          {!syntax.test(active.role)?<small className="dpe-error">{help}</small>:actors.length>0&&<small>{governed&&active.kind!=='person'?'Executed internally by the publication service.':matches.length?matches.map(p=>p.name).join(', '):'No matching actor in this realm.'}</small>}
          <div className="dpe-section">
            <span>Required evidence</span>
            {active.evidence.map((entry,i)=><div className="dpe-line" key={i}>
              <input disabled={governed||firstParty} maxLength={63} aria-label={'Evidence '+(i+1)} value={entry} aria-invalid={!syntax.test(entry)||active.evidence.indexOf(entry)!==i}
                onChange={e=>edit({evidence:active.evidence.map((x,j)=>j===i?format(e.target.value):x)})}/>
              {!governed&&!readOnly&&active.evidence.length>1&&<button type="button" aria-label={'Remove evidence '+(i+1)} onClick={()=>edit({evidence:active.evidence.filter((_,j)=>j!==i)})}><X size={15}/></button>}
            </div>)}
            {active.evidence.some(e=>!syntax.test(e))?<small className="dpe-error">{help}</small>:new Set(active.evidence).size!==active.evidence.length&&<small className="dpe-error">Use unique evidence IDs.</small>}
            {!firstParty&&!governed&&!readOnly&&<button type="button" disabled={active.evidence.length>=48} className="dpe-text" onClick={()=>edit({evidence:[...active.evidence,'']})}><Plus size={14}/> Add evidence</button>}
          </div>
          <div className="dpe-section">
            <span>Prerequisites</span>
            <small>All checked actions must be complete.</small>
            {actions.filter((_,i)=>i!==index).map(a=>
              <label key={a.id} className="dpe-check">
                <input type="checkbox" checked={active.requires.includes(a.id)}
                  disabled={a.id===predecessor||graph.ancestors[actions.indexOf(a)].has(active.id)}
                  onChange={()=>toggle('requires',a.id)}/>{display(a.id)}
              </label>)}
            {actions.length===1&&<small>No other actions.</small>}
          </div>
          <div className="dpe-section">
            <span>Independent of</span>
            <small>Selected actions need a different controller.</small>
            {actions.filter(a=>graph.ancestors[index].has(a.id)||active.independentOf.includes(a.id)).map(a=>
              <label key={a.id} className="dpe-check">
                <input aria-label={'Independent of '+display(a.id)} type="checkbox" disabled={firstParty||governed&&active.kind==='person'&&a.id==='revise'} checked={active.independentOf.includes(a.id)}
                  onChange={()=>toggle('independentOf',a.id)}/>{display(a.id)}
              </label>)}
            {!graph.ancestors[index].size&&!active.independentOf.length&&<small>Select a prerequisite first.</small>}
          </div>
          {live&&!firstParty&&!governed&&(active.kind==='person'||active.effect)&&<div className="dpe-section">
            <label>External delivery<select value={active.effect||''} onChange={e=>setEffect(e.target.value)}>
              <option value="">No external delivery</option>
              {active.kind==='person'&&effects.map(e=><option key={e} value={e}>{e}</option>)}
              {active.effect&&!effects.includes(active.effect)&&<option disabled value={active.effect}>{active.effect} · unavailable</option>}
            </select></label>
            {!effects.length&&<small>Register a delivery route before assigning an effect.</small>}
          </div>}
          {!live&&<div className="dpe-section">
            <label>Effect ID (optional)<input maxLength={63} placeholder="No effect" value={active.effect||''}
              aria-invalid={!!active.effect&&!syntax.test(active.effect)} onChange={e=>setEffect(format(e.target.value))}/></label>
            {active.effect&&!syntax.test(active.effect)&&<small className="dpe-error">{help}</small>}
          </div>}
        </fieldset>
      </div>}
    </div>
  </section>
}
