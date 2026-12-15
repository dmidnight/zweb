import {useRef, useState} from 'react'
import {Check, Copy, Fingerprint, Plus, X} from 'lucide-react'
import './members.css'

type Member={id:string,name:string,roles:string[]}
type Invitation={digest:string,roles:string[],expiresAt:string}
type Workspace={
  realm:string,name:string,book:{head:string},roles:string[],allowedRoles:string[],
  members:Member[],invitations:Invitation[]
}
type Props={
  workspace:Workspace,user:{id:string,name:string},
  command:(path:string,body:unknown)=>Promise<Workspace & {token?:string}>,
  refresh:()=>Promise<unknown>
}
type Action={type:'invite'} | {type:'remove',member:Member} | {type:'revoke',invitation:Invitation}

function Roles({roles}:{roles:string[]}){
  return <div className="row members-roles">{roles.map(r=><span className="badge" key={r}>{r}</span>)}</div>
}

export default function Members(props:Props){
  return <Directory key={props.workspace.realm+'/'+props.user.id} {...props}/>
}

function Directory({workspace:w,user,command,refresh}:Props){
  const dialog=useRef<HTMLDialogElement>(null)
  const code=useRef<HTMLInputElement>(null)
  const [action,setAction]=useState<Action>()
  const [head,setHead]=useState('')
  const [review,setReview]=useState(false)
  const [roles,setRoles]=useState<string[]>([])
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [message,setMessage]=useState('')
  const [token,setToken]=useState('')
  const [visible,setVisible]=useState(false)
  const [copied,setCopied]=useState(false)
  const owner=w.roles.includes('owner')
  const invites=w.invitations??[]

  function start(next:Action){
    setAction(next)
    setHead(w.book.head)
    setRoles(next.type==='invite'?[]:next.type==='remove'?next.member.roles:next.invitation.roles)
    setReview(next.type!=='invite')
    setError('')
    setMessage('')
    dialog.current?.showModal()
  }

  function clear(){
    setToken('')
    setVisible(false)
    setCopied(false)
    setAction(undefined)
  }

  async function sign(){
    if(busy||!action||token||!review||head!==w.book.head)return
    setBusy(true)
    setError('')
    try{
      const fields=action.type==='invite'?{roles}:action.type==='remove'?{userId:action.member.id}:{digest:action.invitation.digest}
      const result=await command('/api/org/'+action.type,{realm:w.realm,head,...fields})
      if(action.type==='invite'){
        if(!result.token)throw Error('No code received. Refresh and review outstanding invitations before trying again.')
        setToken(result.token)
      }else{
        setMessage(action.type==='remove'?'Membership removed.':'Invitation revoked.')
        dialog.current?.close()
      }
      try{await refresh()}catch{
        setMessage('Change saved. Refresh this page to view current membership.')
      }
    }catch(e){setError(e instanceof Error?e.message:'Unable to update membership.')}
    finally{setBusy(false)}
  }

  async function copy(){
    try{
      await navigator.clipboard.writeText(token)
      setCopied(true)
      setError('')
    }catch{
      setVisible(true)
      setError('Clipboard unavailable. Copy the code manually and share it privately.')
      code.current?.select()
    }
  }

  return <div className="members stack">
    <div className="page-head">
      <div><h1>Members</h1><p className="muted">{w.name}</p></div>
      {owner&&<button className="btn primary" disabled={busy} onClick={()=>start({type:'invite'})}><Plus size={16}/>Invite member</button>}
    </div>
    {message&&<p role="status">{message}</p>}
    <section className="card">
      <h2>People <span className="badge">{w.members.length}</span></h2>
      {w.members.map(m=><div key={m.id} className="members-line">
        <div><strong>{m.name}</strong>{m.id===user.id&&' (you)'}<code>{m.id}</code></div>
        <Roles roles={m.roles}/>
        {owner&&m.id!==user.id&&!m.roles.includes('owner')&&<button className="btn small danger" disabled={busy} onClick={()=>start({type:'remove',member:m})}>Remove</button>}
      </div>)}
    </section>
    {owner&&<section className="card">
      <h2>Invitations</h2>
      {!invites.length&&<p className="muted members-line">No outstanding invitations.</p>}
      {invites.map(inv=><div key={inv.digest} className="members-line">
        <div>Expires {new Date(inv.expiresAt).toLocaleString()}<code>{inv.digest}</code></div>
        <Roles roles={inv.roles}/>
        <button className="btn small" disabled={busy} onClick={()=>start({type:'revoke',invitation:inv})}>Revoke</button>
      </div>)}
    </section>}
    <dialog ref={dialog} aria-labelledby="members-title" onClose={clear} onCancel={e=>{if(busy)e.preventDefault()}}>
      {action&&<div className="stack">
        <div className="page-head">
          <h2 id="members-title">{token?'Invitation created':!review?'Invite member':action.type==='invite'?'Review invitation':action.type==='remove'?'Remove member?':'Revoke invitation?'}</h2>
          <button aria-label="Close" disabled={busy} onClick={()=>dialog.current?.close()}><X size={18}/></button>
        </div>
        <p className="muted">{w.name}</p>
        {token?<><p>Share this single-use code privately with the person you invited. It expires in 24 hours. Closing this dialog hides the code permanently.</p>
          <Roles roles={roles}/>
          <input ref={code} aria-label="Invitation code" readOnly value={token} type={visible?'text':'password'}/>
          <div className="row">
            <button className="btn primary" onClick={copy}>{copied?<Check size={16}/>:<Copy size={16}/>}{copied?'Copied':'Copy code'}</button>
            <button className="btn" onClick={()=>setVisible(!visible)}>{visible?'Hide':'Reveal'}</button>
            <button disabled={busy} className="btn" onClick={()=>dialog.current?.close()}>Done</button>
          </div>
        </>:!review?<><p>Select the roles the new member needs.</p>
          <div className="members-grid">{w.allowedRoles.map(r=><label className="row" key={r}>
            <input type="checkbox" checked={roles.includes(r)} onChange={e=>setRoles(e.target.checked?[...roles,r]:roles.filter(v=>v!==r))}/>{r}
          </label>)}</div>
          <button className="btn primary" disabled={!roles.length} onClick={()=>setReview(true)}>Review invitation</button>
        </>:<>
          {action.type==='invite'&&<p>Anyone who has the code and an account on this service can claim these roles and view workspace records. The code expires after one use or 24 hours.</p>}
          {action.type==='remove'&&<div><strong>{action.member.name}</strong><code>{action.member.id}</code><p>This workspace account will lose access to the organization. Earlier activity and any copies already downloaded remain.</p></div>}
          {action.type==='revoke'&&<div><p>This code will stop working immediately.</p><code>{action.invitation.digest}</code></div>}
          <Roles roles={roles}/>
          {head!==w.book.head&&<p role="alert">Workspace changed. Close this dialog and review the latest records.</p>}
          <div className="row">
            <button className="btn" disabled={busy} onClick={()=>action.type==='invite'?setReview(false):dialog.current?.close()}>{action.type==='invite'?'Edit roles':'Cancel'}</button>
            <button className={'btn '+(action.type==='invite'?'primary':'danger')} disabled={busy||head!==w.book.head} onClick={sign}><Fingerprint size={16}/>{busy?'Signing…':action.type==='invite'?'Sign invitation':action.type==='remove'?'Sign removal':'Sign revocation'}</button>
          </div>
        </>}
        {error&&<p role="alert">{error}</p>}
      </div>}
    </dialog>
  </div>
}
