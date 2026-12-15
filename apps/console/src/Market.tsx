import {useEffect,useRef,useState,type FormEvent} from 'react'
import {BadgeCheck,Download,ExternalLink,Globe,Plus,RefreshCw,Search,Star} from 'lucide-react'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import {api,command} from './session'
import {errorMessage} from './errors'
import MarketPayment,{type Order,type Beneficiary,validBeneficiary} from './MarketPayment'
import MarketAge from './MarketAge'
import './market.css'

type Vault=Beneficiary&{realm:string,name:string,threshold:number,signers:string[],status:'active'|'pending'|'frozen'|'retired'}
type Offer={
  beneficiary?:Beneficiary,
  id:string,realm:string,organization:string,title:string,description:string,
  credentialType:string,amount:string,origin:string,createdAt:string,expiresAt:string,
  status:'draft'|'active'|'withdrawn'|'expired',ratingCount:number,ratingSum:number,
  key:JsonWebKey,signature:string,ageIssuer?:string
}
type Application={
  beneficiary?:Beneficiary,
  id:string,offerId:string,title:string,credentialType:string,amount:string,subject:string,reference?:string,
  status:'review'|'proof'|'challenge'|'eligible'|'issued'|'rejected'|'revoked',
  mine:boolean,canReview:boolean,rated:boolean,createdAt:string,paidAwaitingProof?:boolean
}
type Credential={
  id:string,applicationId:string,credentialType:string,organization:string,
  issuedAt:string,expiresAt:string,jwt:string,revoked:boolean
}
type Status={
  vaults:Vault[],
  listingZats:string|null,payments:boolean,delivery:boolean,ageIssuer:string|null,
  organizations:{realm:string,name:string}[],listings:Offer[],applications:Application[],
  orders:{kind:'listing'|'purchase',id:string,order:Order}[],credentials:Credential[]
}
type Challenge={id:string,channel:string,expiresAt:string,commitment:string,opening:string}
type Tab='Browse'|'Applications'|'Listings'|'Credentials'|'Publish'
const ages=['AgeAtLeast18','AgeAtLeast21','AgeAtLeast25','AgeAtLeast65']
const channels=['EmailReceipt','SmsReceipt','PostalReceipt','WhatsAppReceipt']
const base='/api/market/'
const date=(t:string)=>new Date(t).toLocaleString()
const price=(z:string)=>{
  if(z==='0')return 'Free'
  const digits=z.padStart(9,'0')
  return digits.slice(0,-8)+'.'+digits.slice(-8)+' ZEC'
}
function download(name:string,content:string){
  const link=document.createElement('a')
  link.href=URL.createObjectURL(new Blob([content],{type:'application/octet-stream'}))
  link.download=name
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),1000)
}
async function validOffer(offer:Offer){
  try{
    const {signature,key,...body}=offer
    if(offer.amount!=='0'&&!validBeneficiary(offer.beneficiary))return false
    const url=new URL(offer.origin)
    if(url.origin!==offer.origin||offer.status!=='active'||!(Date.parse(offer.expiresAt)>Date.now()))return false
    if(offer.origin!==location.origin&&url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname)))return false
    if(key.kty!=='EC'||key.crv!=='P-256'||key.d||!key.x||!key.y)return false
    const pub=await crypto.subtle.importKey('jwk',key,{name:'ECDSA',namedCurve:'P-256'},false,['verify'])
    const sig=Uint8Array.from(atob(signature.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
    return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pub,sig,bytes({...body,key}))
  }catch{return false}
}

// Remember the original signed route without storing the offer or personal data.
function routePin(user:string,id:string){return 'zweb.market.route/'+hash([user,location.origin,id])}
function routeDigest(amount:string,route:Beneficiary){
  return hash(['zweb.market.route.v1',amount,route.id,route.receiver])
}
function routeMatches(user:string,a:Application){
  if(!a.mine||!validBeneficiary(a.beneficiary))return false
  try{return localStorage.getItem(routePin(user,a.offerId))===routeDigest(a.amount,a.beneficiary)}
  catch{return false}
}
function RouteDetails({route}:{route:Beneficiary}){
  return <details className="mk-route"><summary>Provider vault</summary>
    <p>Vault ID</p><code>{route.id}</code>
    <p>Receiver fingerprint</p><code>{route.receiver}</code>
  </details>
}

function Terms({offer:o}:{offer:Offer}){
  return <>
    <div className="page-head"><span className="badge">{o.credentialType}</span><strong>{price(o.amount)}</strong></div>
    <div><h2>{o.title}</h2><p>{o.organization} · <bdi>{o.origin}</bdi></p></div>
    {o.beneficiary&&<RouteDetails route={o.beneficiary}/>}
    <p className="mk-description">{o.description}</p>
    {o.ageIssuer&&<div><p>Accepted age issuer key</p><code>{o.ageIssuer}</code></div>}
    <div className="mk-rating"><Star size={15}/> {o.ratingCount?
      ((o.ratingSum/o.ratingCount).toFixed(1)+' / 5 · '+o.ratingCount+' issuer-reported ratings'):'No ratings yet'}</div>
    <details><summary>Listing details</summary><p>Listing ID</p><code>{o.id}</code>
      <p>Organization ID</p><code>{o.realm}</code>
      {o.expiresAt&&<p>Expires {date(o.expiresAt)}</p>}
      {o.key&&<><p>Signing key fingerprint</p><code>{hash(o.key)}</code></>}
    </details>
  </>
}

function Discovery({offer:o,user,busy,apply}:{offer:Offer,user:string,busy:boolean,apply:(reference:string)=>void}){
  const storageKey='zweb.market/'+hash([user,o.origin])
  const fingerprint=hash(o.key)
  const [saved,setSaved]=useState(()=>localStorage.getItem(storageKey))
  const [expected,setExpected]=useState('')
  const [reference,setReference]=useState('')
  const [error,setError]=useState('')
  const pinned=saved===fingerprint
  function pin(){
    try{
      if(expected.trim()!==fingerprint)throw Error('The trusted fingerprint does not match this listing.')
      localStorage.setItem(storageKey,fingerprint)
      setSaved(fingerprint)
      setError('')
    }catch(e){setError(errorMessage(e))}
  }
  return <article className="card stack">
    <Terms offer={o}/>
    {o.origin===location.origin?<div className="stack">
      {!channels.includes(o.credentialType)&&!ages.includes(o.credentialType)&&<label>Case reference (optional)
        <input value={reference} maxLength={128} onChange={e=>setReference(e.target.value)} placeholder="Exclude personal details"/>
      </label>}
      <p>{ages.includes(o.credentialType)?'Prove age eligibility privately with a trusted credential. The application remains linked to this account.':channels.includes(o.credentialType)?'Confirm receipt of a delivery code.':'An organization owner will review your application.'} Applying does not send payment.</p>
      <div><button className="btn primary" disabled={busy} onClick={()=>apply(reference.trim())}>Apply</button></div>
    </div>:<div className="stack">
      {pinned?<><p>Matches the key saved on this device. Check the terms and key again at the issuer.</p>
        <a href={o.origin+'/#/market'} target="_blank" rel="noopener noreferrer">Visit issuer <ExternalLink size={15}/></a></>:
        <><p>{saved?'Issuer key changed. Verify any rotation independently.':'Remote issuer. Confirm its signing key independently before visiting.'}</p>
          <label>Trusted key fingerprint<input value={expected} onChange={e=>setExpected(e.target.value)} placeholder="sha256:…"/></label>
          <div><button className="btn" onClick={pin}>{saved?'Replace saved key':'Check and save key'}</button></div>
          {error&&<p role="alert">{error}</p>}</>}
    </div>}
  </article>
}

function Empty({title,children}:{title:string,children:React.ReactNode}){
  return <div className="mk-empty card"><Globe size={26}/><h2>{title}</h2><p>{children}</p></div>
}
function field(f:FormData,name:string){return String(f.get(name)??'').trim()}

function Marketplace({user}:{user:string}){
  const [tab,select]=useState<Tab>('Browse')
  const [status,show]=useState<Status>()
  const [offers,setOffers]=useState<Offer[]>()
  const [query,setQuery]=useState('')
  const [searched,setSearched]=useState('')
  const [localOnly,setLocalOnly]=useState(true)
  const [warning,warn]=useState('')
  const [notice,tell]=useState('')
  const [error,fail]=useState('')
  const [busy,setBusy]=useState(false)
  const [challenges,remember]=useState<Record<string,Challenge>>({})
  const [kind,setKind]=useState('')
  const [selectedRealm,chooseRealm]=useState('')
  const [vaultId,chooseVault]=useState('')
  const [amountText,setAmount]=useState('0')
  const lock=useRef(false)
  const generation=useRef(0)
  const searchGeneration=useRef(0)
  async function lookup(type:string,local=false){
    const ticket=++searchGeneration.current
    setOffers(undefined);warn('');setSearched(type);setLocalOnly(local)
    try{
      const data:{offers:Offer[],warning?:string}=local?await api(base+'catalog'):await api(base+'search',{credentialType:type})
      const valid=await Promise.all(data.offers.map(validOffer))
      if(ticket!==searchGeneration.current)return
      setOffers(data.offers.filter((_,i)=>valid[i]))
      warn([data.warning,valid.includes(false)?'Some results failed local verification and were hidden.':''].filter(Boolean).join(' '))
    }catch(e){
      if(ticket===searchGeneration.current){warn(errorMessage(e));setOffers([])}
    }
  }
  async function loadStatus(){
    const ticket=++generation.current
    const data:Status=await api(base+'status')
    if(ticket===generation.current)show(data)
    return ticket===generation.current
  }
  async function refresh(){
    if(await loadStatus()&&tab==='Browse')await lookup(searched,localOnly)
  }
  useEffect(()=>{
    let active=true
    refresh().catch(e=>{if(active)fail(errorMessage(e))})
    return ()=>{active=false;generation.current++;searchGeneration.current++}
  },[])
  function open(t:Tab){
    if(t==='Publish'&&tab!=='Publish'){chooseRealm('');chooseVault('');setAmount('0');setKind('')}
    select(t);tell('');fail('')
    if(t==='Browse'){setQuery('');void lookup('',true)}
    else if(status)void run(async()=>{await loadStatus()})
  }
  async function run(task:()=>Promise<void>){
    if(lock.current)return
    lock.current=true;setBusy(true);fail('');tell('')
    try{await task()}
    catch(e){fail(errorMessage(e))}
    finally{lock.current=false;setBusy(false)}
  }
  function submit(path:string,input:Record<string,unknown>,message:string,next?:Tab){
    void run(async()=>{
      const result=await command(base+path,input)
      if(path==='contact/start')remember(old=>({...old,[String(input.applicationId)]:result}))
      if(next)select(next)
      tell(message)
      await loadStatus()
    })
  }
  function form(action:(data:FormData)=>void){
    return (e:FormEvent<HTMLFormElement>)=>{e.preventDefault();action(new FormData(e.currentTarget))}
  }
  const s=status
  const realm=selectedRealm||s?.organizations[0]?.realm
  const vaults=(s?.vaults??[]).filter(v=>v.realm===realm&&v.status==='active'&&validBeneficiary(v))
  const selected=vaults.find(v=>v.id===vaultId)
  const paid=amountText!==''&&amountText!=='0'
  async function recover(a:Application,expected:string){
    if(!a.mine||!validBeneficiary(a.beneficiary)||expected!==a.beneficiary.receiver)
      throw Error('The provider fingerprint does not match this application.')
    const key=routePin(user,a.offerId)
    const digest=routeDigest(a.amount,a.beneficiary)
    const data:{offers:Offer[]}=await api(base+'catalog')
    const o=data.offers.find(item=>item.id===a.offerId&&item.origin===location.origin)
    if(!o||o.credentialType!==a.credentialType||!validBeneficiary(o.beneficiary)||
      routeDigest(o.amount,o.beneficiary)!==digest||!(await validOffer(o)))
      throw Error('Could not verify the original signed listing. Reconcile outstanding payments with the provider.')
    const prior=localStorage.getItem(key)
    if(prior&&prior!==digest)throw Error('This device already has a different vault pin. Contact the provider.')
    localStorage.setItem(key,digest)
    await loadStatus()
    tell('The provider vault matches the signed listing.')
  }
  function apply(o:Offer,reference:string){
    if(o.amount!=='0'){
      try{
        if(!validBeneficiary(o.beneficiary))throw Error()
        const key=routePin(user,o.id)
        const pin=routeDigest(o.amount,o.beneficiary)
        const saved=localStorage.getItem(key)
        if(saved&&saved!==pin){fail('The original price or vault changed. Contact the issuer.');return}
        localStorage.setItem(key,pin)
      }catch{fail('Unable to pin this provider vault on this device.');return}
    }
    submit('apply',{offerId:o.id,...(reference?{reference}:{})},'Application submitted.','Applications')
  }
  return <div className="mk stack">
    <div className="page-head"><div><div className="eyebrow">Credential exchange</div><h1>Credential marketplace</h1></div>
      <div className="row">
        <button className="btn small" disabled={busy} onClick={()=>run(refresh)}><RefreshCw size={15}/>Refresh</button>
        <button className="btn primary" disabled={busy} onClick={()=>open('Publish')}><Plus size={16}/>Publish</button>
      </div>
    </div>
    <nav aria-label="Marketplace" className="mk-tabs">{(['Browse','Applications','Listings','Credentials'] as const).map(t=>
      <button key={t} aria-current={tab===t?'page':undefined} disabled={busy} onClick={()=>open(t)}>{t}</button>)}
    </nav>
    {error&&<p role="alert">{error}</p>}
    {notice&&<p className="mk-notice" role="status">{notice}</p>}
    {!s&&!error&&<p role="status">Loading marketplace…</p>}
    {s?.orders.map(row=>{
      const a=row.kind==='purchase'?s.applications.find(item=>item.id===row.id&&item.mine):undefined
      return <MarketPayment key={row.order.id} {...row} refresh={async()=>{tell('');await refresh()}}
        beneficiary={a&&routeMatches(user,a)?a.beneficiary:undefined}
        expectedAmount={row.kind==='listing'?s.listingZats:a?.amount}/>
    })}
    {s&&tab==='Browse'&&<>
      <form className="card stack" onSubmit={form(()=>run(()=>lookup(query.trim())))}>
        <div className="mk-line"><label>Search by credential type
          <input list="mk-types" placeholder="All types" maxLength={64} value={query} onChange={e=>setQuery(e.target.value)}/>
        </label><button className="btn primary" disabled={busy}><Search size={16}/>Search</button></div>
        <div className="mk-types">{channels.map(c=><button type="button" key={c} className="badge" disabled={busy} onClick={()=>{setQuery(c);void run(()=>lookup(c))}}>{c}</button>)}</div>
        <p>Search checks this node and connected peers. Peers can see the requested type. Verify issuers independently before sharing information.</p>
      </form>
      <div className="page-head"><h2>{localOnly?'Local offers':'Search results'}</h2>{offers&&<span className="badge">{offers.length} listings</span>}</div>
      {warning&&<p role="alert">{warning}</p>}
      {offers===undefined?<p role="status">Checking signed listings…</p>:!offers.length?
        <Empty title={searched?'No matching credentials':'No listings found'}>Search by exact type or check your <a href="#/network">discovery connections</a>.</Empty>:
        <div className="mk-grid">{offers.map(o=><Discovery key={hash([o.origin,o.id,o.key])} offer={o} user={user} busy={busy}
          apply={reference=>apply(o,reference)}/>)}</div>}
    </>}
    <datalist id="mk-types">{(tab==='Publish'&&!s?.ageIssuer?channels:[...channels,...ages]).map(c=><option key={c} value={c}/>)}</datalist>
    {s&&tab==='Publish'&&<form className="card stack" onSubmit={form(f=>{
      const amount=field(f,'amount')
      if(BigInt(amount)>2100000000000000n){fail('Price exceeds the ZEC supply limit.');return}
      if(amount!=='0'&&(!selected||field(f,'vaultId')!==selected.id||selected.realm!==field(f,'realm'))){
        fail('Select an active provider vault for this organization.');return
      }
      submit('publish',{...(amount!=='0'?{vaultId}:{}),realm:field(f,'realm'),title:field(f,'title'),description:field(f,'description').replace(/[\r\n\t]+/g,' '),credentialType:field(f,'credentialType'),amount},
        'Listing created. Settle the publication fee to make it public.','Listings')
    })}>
      <div className="page-head"><h2>Publish an offer</h2><span className="badge">30 days</span></div>
      {!s.organizations.length&&<p>Create an organization or sign in as an organization owner to list credentials.</p>}
      {!s.listingZats&&<p className="mk-warning">Paid publishing is unavailable. The operator must configure a listing fee and a shielded receiver.</p>}
      <label>Organization<select required name="realm" value={realm??''} onChange={e=>{chooseRealm(e.target.value);chooseVault('')}}>{s.organizations.map(o=><option key={o.realm} value={o.realm}>{o.name}</option>)}</select></label>
      <label>Listing title<input required name="title" maxLength={100}/></label>
      <label>Description<textarea required name="description" maxLength={600} placeholder="Explain the evidence required and what the credential attests."/></label>
      <div className="mk-grid">
        <label>Credential type<input required name="credentialType" list="mk-types" pattern="[A-Z][A-Za-z0-9]{2,63}" title="Start with an uppercase letter and use 3–64 letters or digits" placeholder="EmailReceipt" value={kind} onChange={e=>setKind(e.target.value)}/></label>
        <label>Price in zatoshis<input required name="amount" inputMode="numeric" pattern="0|[1-9][0-9]{0,15}" value={amountText} onChange={e=>setAmount(e.target.value)}/></label>
      </div>
      {paid&&<div className="mk-route stack">
        <label>Provider vault<select required name="vaultId" value={selected?.id??''} onChange={e=>chooseVault(e.target.value)}>
          <option value="" disabled>Select a revenue destination</option>
          {vaults.map(v=><option key={v.id} value={v.id}>{v.name} · {v.threshold} of {v.signers.length} · {v.receiver.slice(0,12)}…</option>)}
        </select></label>
        {selected&&<div><p>Receiver fingerprint</p><code>{selected.receiver}</code></div>}
        <p>{vaults.length?'Credential payments go to this vault. The listing fee goes to the marketplace operator.':'This organization needs an active vault to receive payments.'} <a href="#/treasuries">Manage vaults</a></p>
        <p>The listing publishes the vault ID and receiver fingerprint. Listings using the same vault can be linked.</p>
      </div>}
      {ages.includes(kind)&&s.ageIssuer&&<div><p>Accepted age issuer key</p><code>{s.ageIssuer}</code></div>}
      <p>{ages.includes(kind)?(s.ageIssuer?'Applicants must prove their age with a credential from the accepted issuer.':'The operator must configure a trusted age issuer.'):channels.includes(kind)?
        (s.delivery?'Applicants must verify a delivery code.':'The operator must configure a delivery adapter for receipt verification.'):
        'Organization owners review custom applications. Receipt types require a delivery code.'} Enter 0 for free issuance. Paid issuance accepts shielded ZEC via x402.</p>
      <p>Your organization and offer details become public after payment. Third parties may retain copies after withdrawal. Changing terms requires a new listing.</p>
      <div className="page-head">
        <strong>{s.listingZats?'Listing fee · '+price(s.listingZats):'Listing fee unavailable'}</strong>
        <button className="btn primary" disabled={busy||(paid&&!selected)||!s.listingZats||!s.organizations.length||(channels.includes(kind)&&!s.delivery)||(ages.includes(kind)&&!s.ageIssuer)}>Create listing</button>
      </div>
    </form>}
    {s&&tab==='Listings'&&(!s.listings.length?<Empty title="No organization listings">Use Publish to create an offer as an organization owner.</Empty>:
      <div className="mk-grid">{s.listings.map(o=><article className="card stack" key={o.id}>
        <Terms offer={o}/>
        <div className="page-head"><span className="badge">{o.status}</span>
          {o.status==='active'&&<button className="btn danger" disabled={busy} onClick={()=>submit('withdraw',{id:o.id},'Listing withdrawn.')}>Withdraw</button>}
        </div>
      </article>)}</div>)}
    {s&&tab==='Applications'&&(!s.applications.length?<Empty title="No applications">Applications and review requests will appear here.</Empty>:
      s.applications.map(a=>{
        const applicationId=a.id
        const challenge=challenges[a.id]
        return <article className="card stack" key={a.id}>
          <div className="page-head">
            <div><div className="eyebrow">{a.mine?'My application':'Organization review'}</div>
              <h2>{a.title}</h2><p>{a.credentialType} · {price(a.amount)} · {date(a.createdAt)}</p>
            </div>
            <span className="badge">{a.status}</span>
          </div>
          {a.beneficiary&&<RouteDetails route={a.beneficiary}/>}
          {a.mine&&a.amount!=='0'&&a.status==='eligible'&&!routeMatches(user,a)&&
            <form className="mk-route stack" onSubmit={form(f=>run(()=>recover(a,field(f,'fingerprint'))))}>
              <p role="alert">No matching vault pin. Use the original application device or independently confirm the provider fingerprint and signed listing here.</p>
              <label>Trusted receiver fingerprint<input name="fingerprint" required autoComplete="off" pattern="[0-9a-f]{64}"/></label>
              <div><button className="btn small" disabled={busy}>Verify provider vault</button></div>
            </form>}
          {a.reference&&<p>Case reference · {a.reference}</p>}
          <details open={!a.mine}><summary>Application details</summary><code>{a.id}</code><p>Credential subject</p><code>{a.subject}</code></details>
          {a.canReview&&a.status==='review'&&<>
            <p>Confirm the evidence independently before approving this subject.</p>
            <div className="row">
              <button className="btn primary" disabled={busy} onClick={()=>submit('review',{applicationId,approve:true},'Application approved.')}>Approve</button>
              <button className="btn danger" disabled={busy} onClick={()=>submit('review',{applicationId,approve:false},'Application rejected.')}>Reject</button>
            </div>
          </>}
          {a.canReview&&a.status==='issued'&&<div>
            <button className="btn danger" disabled={busy} onClick={()=>submit('revoke',{applicationId},'Credential revoked.')}>Revoke credential</button>
          </div>}
          {a.mine&&a.status==='review'&&<p>Waiting for review by the issuer.</p>}
          {a.mine&&a.paidAwaitingProof&&<p role="status">Payment confirmed. Refresh your age proof and claim without paying again. If the issuer remains unavailable, contact the provider with your receipt.</p>}
          {a.mine&&a.status==='eligible'&&ages.includes(a.credentialType)&&<p>Claim within five minutes of proving and before UTC midnight. Refresh Applications if a new proof is needed.</p>}
          {a.mine&&a.status==='proof'&&<MarketAge applicationId={applicationId} userId={user} refresh={refresh}/>}
          {a.mine&&a.status==='challenge'&&<>
            <p>Use an address you control. The issuer and its delivery provider will receive it. The credential proves receipt at a point in time.</p>
            <form autoComplete="off" className="mk-line" onSubmit={form(f=>submit('contact/start',{applicationId,address:field(f,'address')},'Code requested. Save the private opening before leaving this page.'))}>
              <label>Delivery address<input name="address" required type={a.credentialType==='EmailReceipt'?'email':'text'} placeholder={a.credentialType==='PostalReceipt'?'Full postal address':a.credentialType==='EmailReceipt'?'Your email address':'International phone number with +'}/></label>
              <button className="btn" disabled={busy||!s.delivery}>Send code</button>
            </form>
            {!s.delivery&&<p>Delivery is unavailable on this node.</p>}
            {challenge&&<div className="stack">
              <p>Code expires {date(challenge.expiresAt)}. Keep this private opening secure to prove which address matches the credential. It is only available in this session.</p>
              <div><button className="btn small" onClick={()=>download('private-opening.json',JSON.stringify(challenge))}><Download size={15}/>Save private opening</button></div>
            </div>}
            <form autoComplete="off" className="mk-line" onSubmit={form(f=>submit('contact/confirm',{applicationId,code:field(f,'code')},'Delivery verified.'))}>
              <label>Verification code<input required name="code" inputMode="numeric" pattern="[0-9]{8}" maxLength={8} autoComplete="one-time-code" placeholder="8 digits"/></label>
              <button className="btn primary" disabled={busy}>Verify code</button>
            </form>
          </>}
          {a.mine&&a.status!=='challenge'&&challenge&&<div>
            <button className="btn small" onClick={()=>download('private-opening.json',JSON.stringify(challenge))}><Download size={15}/>Save private opening</button>
          </div>}
          {a.mine&&a.status==='eligible'&&!s.orders.some(row=>row.kind==='purchase'&&row.id===a.id)&&<div>
            <button className="btn primary" disabled={busy||(a.amount!=='0'&&!routeMatches(user,a))} onClick={()=>submit('claim',{applicationId},a.amount==='0'||a.paidAwaitingProof?'Credential issued. Open Credentials to download it.':'Invoice created. Complete payment to receive your credential.')}>Claim credential</button>
          </div>}
          {a.mine&&a.status==='issued'&&(a.rated?<p>Rating submitted.</p>:
            <form className="mk-line" onSubmit={form(f=>submit('rate',{applicationId,stars:Number(field(f,'stars'))},'Rating submitted.'))}>
              <label>Rating<select name="stars" required defaultValue=""><option value="" disabled>Select a rating</option>
                {[1,2,3,4,5].map(n=><option key={n} value={n}>{n} / 5</option>)}</select></label>
              <button className="btn" disabled={busy}>Submit rating</button>
            </form>)}
        </article>
      }))}
    {s&&tab==='Credentials'&&(!s.credentials.length?<Empty title="No marketplace credentials">Your issued credentials will be available for private download.</Empty>:
      s.credentials.map(c=><article className="card stack" key={c.id}>
        <div className="page-head"><h2><BadgeCheck size={18}/> {c.credentialType}</h2>
          <span className="badge">{c.revoked?'Revoked':Date.parse(c.expiresAt)<=Date.now()?'Expired':'Issued'}</span>
        </div>
        <p>{c.organization} · Issued {date(c.issuedAt)} · Expires {date(c.expiresAt)}</p>
        <code>{c.id}</code>
        <p>This signed credential may identify you. Save it privately and share only with trusted recipients.</p>
        <div><button className="btn" onClick={()=>download(c.id+'.jwt',c.jwt)}><Download size={16}/>Download credential</button></div>
      </article>))}
  </div>
}

export default function Market({user}:{user:{id:string}}){
  return <Marketplace key={user.id} user={user.id}/>
}
