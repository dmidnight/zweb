import {useState} from 'react'
import {ArrowRight, BadgeCheck, Circle, CircleCheck, Download, FileKey2, RefreshCw, ShieldCheck} from 'lucide-react'
import {challengeDigest, exportBundle, inspect, type ExchangeRecord, type ExchangeState as ExchangeData} from '../../../packages/exchange/index.ts'
import './exchange.css'

const time = (d:string)=>new Date(d).toLocaleString([], {dateStyle:'medium',timeStyle:'short'})
const nonce = ()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('')
type Actor={id:string,name:string,controller?:string,kind:string,roles:string[]}
type Command={type:string,id?:string,actorId?:string,qualified?:boolean,nonce?:string,consent?:boolean,challenge?:string}
type Props={
  state:{actors:Actor[],actor:Actor,exchange:ExchangeData,now:string}
  send:(cmd:Command)=>Promise<{exchange?:ExchangeData}|undefined>
  navigate:(path:string,id?:string)=>void
}
type ImportResult={invalid:true}|{invalid:false,credential:unknown,status:unknown}
function download(record:ExchangeRecord){
  const url=URL.createObjectURL(new Blob([JSON.stringify(exportBundle(record),null,2)],{type:'application/json'}))
  const anchor=document.createElement('a')
  anchor.href=url
  anchor.download='demo-credential-'+record.id+'.json'
  anchor.click()
  setTimeout(()=>URL.revokeObjectURL(url),500)
}

export default function Exchange({state,send,navigate}:Props) {
  const {actors,actor,exchange,now}=state
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [qualifies,setQualifies]=useState(true)
  const [fileData,setFileData]=useState<ImportResult|null>(null)
  const review=fileData && (fileData.invalid ? {verdict:'Invalid file',signature:false} : inspect(fileData.credential,fileData.status,now))
  const records=exchange.records
  const selected=location.hash.split('/')[2]
  const r=records.find(x=>x.id===selected) || records[0]
  const result=r?.credential?inspect(r.credential,r.status,now):null
  const expired=r?.stage==='challenged'?r.challenge.payload.expires<=now:r?.stage==='presented'&&(!r.application||r.application.payload.expires<=now)
  const name=(id:string)=>actors.find(a=>a.id===id)?.name || id

  async function run(cmd:Command){
    setBusy(true)
    setError('')
    try{
      const next=await send(cmd)
      if(cmd.type==='exchange.start') navigate('exchange',next?.exchange?.records[0]?.id)
    }catch(e){setError((e as Error).message)}
    finally {setBusy(false)}
  }
  function button(role:string,label:string,cmd:Command,owner?:string,variant='primary'){
    const ownerController=actors.find(a=>a.id===r?.owner)?.controller
    const eligible=actors.filter(a=>a.kind==='person'&&a.roles.includes(role)&&(!owner||owner===a.id)
      &&(cmd.type!=='exchange.issue'||(ownerController&&a.controller&&a.controller!==ownerController)))
    const can=eligible.some(a=>a.id===actor.id)
    if(can) return <button className={'btn '+variant} disabled={busy} onClick={()=>run(cmd)}>{label}<ArrowRight size={15}/></button>
    if(!eligible.length)return <small>No eligible {role} available.</small>
    return <button className="btn" disabled={busy} onClick={()=>run({type:'session.select',actorId:eligible[0].id})}>Switch to {eligible[0].name} · {role}</button>
  }
  async function checkFile(file:File){
    setFileData(null)
    try{
      if(file.size>64000)throw Error('File too large')
      const data=JSON.parse(await file.text())
      if(data.profile!=='demo-credential/1')throw Error('Unknown profile')
      setFileData({invalid:false,credential:data.credential,status:data.status})
    }catch{setFileData({invalid:true})}
  }
  return <div className="dcx stack">
    <div className="page-head"><div><div className="eyebrow">Credential exchange</div><h1>Exchange</h1></div><span className="badge">Local simulation</span></div>
    <div className="dcx-layout">
      <div className="stack">
        <div className="card dcx-offer">
          <div className="dcx-icon"><FileKey2 size={22}/></div>
          <h2>Rental readiness</h2>
          <p>Combine two signed statements into a single credential. The recipient sees only whether both conditions were met.</p>
          <dl><dt>Issuer</dt><dd>Gateway</dd><dt>Valid for</dt><dd>7 days</dd><dt>Charge</dt><dd>Free</dd></dl>
          <label>Sample applicant
            <select value={qualifies?'yes':'no'} onChange={e=>setQualifies(e.target.value==='yes')}>
              <option value="yes">Meets both conditions</option>
              <option value="no">Below income threshold</option>
            </select>
          </label>
          {button('applicant','Request challenge',{type:'exchange.start',qualified:qualifies,nonce:nonce()})}
          <details><summary>Signed offer</summary><pre>{JSON.stringify(exchange.offer,null,2)}</pre></details>
        </div>
        <div className="card">
          <h3>Check an exported file</h3>
          <p>Verify a local sample against the built-in issuer key. Status reflects the included signed receipt only.</p>
          <input type="file" aria-label="Verify credential file" accept=".json" onChange={e=>{if(e.target.files?.[0])void checkFile(e.target.files[0]);e.target.value=''}}/>
          {review&&<p role="status">{review.verdict} · Signature {review.signature?'verified':'unverified'}</p>}
        </div>
      </div>
      <div className="stack">
        {error&&<div className="card dcx-error" role="alert">{error}</div>}
        <div className="card">
          <div className="dcx-heading"><h2>Exchange record</h2>{r&&<span className="badge">{expired?'expired':r.stage}</span>}</div>
          {!r?<div className="dcx-blank"><ShieldCheck size={38}/><h3>Ready to exchange</h3><p>Request a challenge to preview the exact fields shared with the issuer.</p></div>:<>
            <p>{name(r.owner)} · {time(r.challenge.payload.issuedAt)}</p>
            <ol className="dcx-steps">
              {([['Challenge',r.challenge],['Consent',r.application],['Decision',r.decision],['Import',r.receipt]] as const).map(([label,doc])=>
                <li key={label} data-done={!!doc}>{doc?<CircleCheck size={17}/>:<Circle size={17}/>} {label}</li>)}
            </ol>
            <section className="dcx-panel">
              <h3>Disclosure to Gateway</h3>
              <dl><dt>Income ≥ $6,000 / month</dt><dd>{r.inputs[0].payload.value?'Yes':'No'}</dd><dt>Active account</dt><dd>Yes</dd></dl>
              <p>Payroll and Bank provide signed answers and an exchange-specific alias. No account numbers or exact amounts are included. Records stay in this workspace.</p>
            </section>
            {expired ? <p role="alert">This request expired. Request a fresh challenge to continue.</p> : <>
              {r.stage==='challenged'&&<>
                <p>Challenge expires {time(r.challenge.payload.expires)}.</p>
                {button('applicant','Consent and share',{type:'exchange.present',id:r.id,consent:true,challenge:challengeDigest(r)},r.owner)}
              </>}
              {r.stage==='presented'&&<>
                <p>Evidence submitted. An independent publisher can now evaluate both statements.</p>
                {button('publisher','Evaluate application',{type:'exchange.issue',id:r.id})}
              </>}
              {r.stage==='declined'&&<p>Declined. The required income statement was negative. No credential was issued.</p>}
            </>}
            {result&&r.credential&&<section className="dcx-result">
              <div className="dcx-heading"><h3><BadgeCheck size={17}/> {result.verdict}</h3>
              <button className="btn small" onClick={()=>download(r)}><Download size={15}/> Export</button></div>
              <p>ES256 signature {result.signature?'verified':'invalid'} · Credential expires {time(r.credential.payload.validUntil)}.</p>
              {!!r.withdrawal&&<p>Payroll withdrew the supporting statement. The issuer revoked the derived claim.</p>}
              {r.stage==='issued'&&result.verdict==='Valid'&&button('applicant','Import credential',{type:'exchange.import',id:r.id},r.owner)}
              {result.verdict==='Unknown status'&&<><p><RefreshCw size={14}/> Status receipt expired. Refresh before relying on this claim.</p>
                {button('publisher','Refresh signed status',{type:'exchange.refresh',id:r.id})}</>}
              {['issued','imported'].includes(r.stage)&&<details><summary>Revoke or withdraw evidence</summary>
                <p>These actions permanently revoke this sample credential.</p>
                <div className="dcx-buttons">
                  {button('publisher','Revoke credential',{type:'exchange.revoke',id:r.id},undefined,'danger')}
                  {button('registrar','Withdraw source',{type:'exchange.withdraw',id:r.id},undefined,'danger')}
                </div></details>}
            </section>}
            <details><summary>Signed message history</summary><pre>{JSON.stringify(r,null,2)}</pre></details>
          </>}
        </div>
        {r&&<div className="card"><h3>Exchange history</h3>
          {records.map(record=><button className="dcx-link" key={record.id} aria-pressed={record.id===r.id}
            onClick={()=>{setError('');navigate('exchange',record.id)}}><span>{name(record.owner)} · {time(record.challenge.payload.issuedAt)}</span><span>{record.stage}</span></button>)}</div>}
      </div>
    </div>
    <small className="muted">Synthetic data and public test keys only. This demonstration does not establish real-world identity or eligibility.</small>
  </div>
}
