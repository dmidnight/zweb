import {useEffect,type FormEvent} from 'react'
import {NotebookPen} from 'lucide-react'

export function NewNote({save,close,disabled}:{save:(file:File)=>void,close:()=>void,disabled:boolean}) {
  function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields=new FormData(event.currentTarget)
    save(new File([String(fields.get('note'))],String(fields.get('title')).trim(),{type:'text/plain'}))
  }
  return <form method="dialog" className="stack z-drive-note" autoComplete="off" onSubmit={submit}>
    <h3><NotebookPen size={17}/> Private note</h3>
    <label>Title<input autoFocus name="title" maxLength={220} required spellCheck={false} disabled={disabled}/></label>
    <label>Note<textarea name="note" rows={4} maxLength={100000} required spellCheck={false} disabled={disabled}/></label>
    <div className="row">
      <button className="btn primary" disabled={disabled}>Save note</button>
      <button className="btn" type="button" onClick={close} disabled={disabled}>Cancel</button>
    </div>
  </form>
}

export function OpenNote({text,close}:{text:string,close:()=>void}) {
  useEffect(()=>{
    const timer=setTimeout(close,5*60*1000)
    const hide=()=>{if(document.hidden)close()}
    document.addEventListener('visibilitychange',hide)
    window.addEventListener('pagehide',close)
    return ()=>{
      clearTimeout(timer)
      document.removeEventListener('visibilitychange',hide)
      window.removeEventListener('pagehide',close)
    }
  },[close])
  return <div className="stack z-drive-note">
    <p>{text}</p>
    <div className="page-head">
      <small>Closes in five minutes or when you leave this tab.</small>
      <button type="button" className="btn small" onClick={close}>Close note</button>
    </div>
  </div>
}
