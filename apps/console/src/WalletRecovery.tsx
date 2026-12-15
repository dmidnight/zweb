import {useEffect,useState,type FormEvent} from 'react'
import {lockStorage,newStorageSecret,open,seal,unlockStorage} from '../../../packages/identity/wallet-archive.ts'
import {type Bundle,verify} from '../../../packages/identity/index.ts'
import {recover} from '../../../packages/identity/recovery.ts'
import {pin} from './portable-pin'
import {readJSON} from './RecoveryUnlock'
import {createRecovery,disableRecovery,enrollRecovery,recoverAccount,recoveryStatus,type Recovery} from './account-recovery'
import {api} from './session'

type IdentityBackup={bundle:Bundle,shares:unknown[]}
type Payload={profile:'zweb.wallet-backup/1',account:Recovery,storage:string,identity?:IdentityBackup}

function verifyIdentity({bundle,shares}:IdentityBackup){
  const {did}=verify(bundle)
  verify(bundle,localStorage.getItem(pin(did))??undefined)
  recover(bundle,shares).fill(0)
}

async function readKit(fields:FormData):Promise<Payload>{
  const archive=await readJSON(fields.get('archive'),3*1024*1024)
  const parts=await Promise.all(['one','two'].map(name=>readJSON(fields.get(name))))
  const payload=await open(archive,parts) as Payload
  if(payload.profile!=='zweb.wallet-backup/1'||typeof payload.account?.userId!=='string'||!payload.account.userId||
    payload.account.origin!==location.origin||!payload.account.privateJwk?.d||
    !/^[a-zA-Z0-9_-]{43}$/.test(payload.storage))throw Error('Invalid backup')
  return payload
}

function Files({items,done}:{items:[string,unknown][],done?:()=>void}){
  const [saved,set]=useState<string[]>([])
  return <div className="row">{items.map(([name,data])=><button key={name} className="btn small" type="button" onClick={()=>{
    const a=document.createElement('a')
    const url=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}))
    a.href=url
    a.download='zweb-'+name+'.json'
    a.click()
    setTimeout(()=>URL.revokeObjectURL(url),1000)
    const updated=[...new Set([...saved,name])]
    set(updated)
    if(updated.length===items.length)done?.()
  }}>{saved.includes(name)?'✓ ':''}Download {name}</button>)}</div>
}

function Inputs(){
  return <>
    <label>Wallet archive<input type="file" required name="archive" accept=".json"/></label>
    <label>First wallet share<input type="file" required name="one" accept=".json"/></label>
    <label>Second wallet share<input type="file" required name="two" accept=".json"/></label>
  </>
}

function Phrase(){
  return <>
    <label>New daily key passphrase<input name="phrase" type="password" autoComplete="new-password" required minLength={14} maxLength={1024}/></label>
    <label>Repeat daily key passphrase<input name="confirm" type="password" autoComplete="new-password" required minLength={14} maxLength={1024}/></label>
  </>
}

function phrase(fields:FormData){
  const value=fields.get('phrase')
  if(typeof value!=='string'||value!==fields.get('confirm')||Array.from(value.trim()).length<14)throw Error('Passphrases must match and have at least 14 characters.')
  return value
}

type Pending={payload:Payload,files:[string,unknown][]}

export function EnrollKit({wallet}:{wallet:string}){
  const [status,update]=useState<boolean>()
  const [items,list]=useState<Bundle[]>([])
  const [pending,stage]=useState<Pending>()
  const [busy,set]=useState(false)
  const [saved,confirm]=useState(false)
  const [error,report]=useState('')
  const [notice,say]=useState('')
  const [did,select]=useState('')
  const [reuse,toggle]=useState(false)
  useEffect(()=>{
    let live=true
    recoveryStatus().then(r=>{if(live){update(r.enabled);toggle(r.enabled||sessionStorage.getItem('zweb.restore')===wallet)}}).catch(()=>{if(live)report('Unable to check recovery status.')})
    api('/api/portable/list').then(({items}:{items:{bundle:Bundle}[]})=>{
      if(live)list(items.map(i=>i.bundle).filter(bundle=>{verify(bundle);return true}))
    }).catch(()=>{if(live)report('Cannot list portable identities. Reload before including a DID.')})
    return ()=>{live=false}
  },[wallet])
  async function execute(action:()=>Promise<void>,failure:string){
    if(busy)return
    set(true);report('');say('')
    try{await action()}catch{report(failure)}finally{set(false)}
  }
  function prepare(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=new FormData(e.currentTarget)
    void execute(async()=>{
      const password=phrase(fields)
      const storage=reuse?await unlockStorage(wallet,await readJSON(fields.get('daily')),String(fields.get('existing'))):newStorageSecret()
      const account=await createRecovery(wallet)
      const payload:Payload={profile:'zweb.wallet-backup/1',account,storage}
      if(did){
        const bundle=items.find(b=>b.did===did)!
        const shares=await Promise.all(['a','b'].map(name=>readJSON(fields.get(name))))
        payload.identity={bundle,shares}
        verifyIdentity(payload.identity)
      }
      const daily=await lockStorage(wallet,storage,password)
      const {archive,shares}=await seal(payload)
      stage({payload,files:[['daily-key',daily],['wallet-archive',archive],
        ...shares.map((share,i):[string,unknown]=>['wallet-share-'+(i+1),share])]})
      confirm(false)
    },'Could not prepare the kit. Check the selected keys, DID version and matching passphrases of at least 14 characters.')
  }
  function activate(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=new FormData(e.currentTarget)
    void execute(async()=>{
      if(!pending||!saved)throw Error()
      const restored=await readKit(fields)
      if(JSON.stringify(restored)!==JSON.stringify(pending.payload))throw Error()
      await enrollRecovery(pending.payload.account)
      update(true);toggle(true);stage(undefined);select('')
      sessionStorage.removeItem('zweb.restore')
      say('Wallet recovery enabled. Move each share to a different secure place and remove extra copies.')
    },'Recovery was not confirmed. Verify the newly downloaded kit and approve with a current passkey. Refresh to check status before replacing it.')
  }
  return <section className="card stack recovery-kit">
    <h2>Wallet recovery</h2>
    <p>Recovery on this service is {status===undefined?'unconfirmed':status?'enabled':'disabled'}. An archive and two of three wallet shares can replace all passkeys and unlock files protected by the daily key. Keep shares apart.</p>
    <p>The archive does not contain your records, older file passwords or organization keys. Preserve your encrypted files and independent backups. Never send a share to support.</p>
    {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {status!==undefined&&!pending&&<>
      <details><summary>{status?'Replace recovery kit':'Set up wallet recovery'}</summary>
        <form className="stack" method="dialog" autoComplete="off" onSubmit={prepare}>
          <label><input type="checkbox" checked={reuse} onChange={e=>toggle(e.target.checked)}/> Keep my current daily key</label>
          {reuse?<>
            <label>Current daily key<input name="daily" type="file" required accept=".json"/></label>
            <label>Current daily key passphrase<input type="password" name="existing" required autoComplete="off"/></label>
          </>:<p>A new daily key protects new files only. Keep any older key and passphrase for existing records.</p>}
          <Phrase/>
          <label>Also back up one portable DID<select value={did} onChange={e=>select(e.target.value)}>
            <option value="">No DID included</option>{items.map(b=><option key={b.did} value={b.did}>{b.did}</option>)}
          </select></label>
          {did&&<><p>Include the current public history and two successor shares. Refresh this backup after every DID rotation. This gives the wallet recovery quorum control over that DID.</p>
            <label>First DID share<input name="a" type="file" required accept=".json"/></label>
            <label>Second DID share<input name="b" type="file" required accept=".json"/></label></>}
          <p>Use a long, unique passphrase with at least 14 characters. Only the public recovery key is sent to the service.</p>
          <button className="btn" disabled={busy}>Prepare wallet kit</button>
        </form>
      </details>
      {status&&<details><summary>Disable account recovery</summary>
        <p>Disabling or replacing the account key cannot revoke offline access to archived storage or DID keys. Rotate those separately after exposure.</p>
        <button className="btn danger" disabled={busy} onClick={()=>execute(async()=>{
          await disableRecovery();update(false);say('Account recovery disabled.')
        },'Could not confirm deactivation. Refresh to check status.')}>Disable with passkey</button></details>}
    </>}
    {pending&&<form className="stack" method="dialog" onSubmit={activate}>
      <p>Keep your daily key and its passphrase for normal use. Save the archive separately. Avoid synced download folders. Select your new archive and two shares below to test them before activation.</p>
      <Files items={pending.files} done={()=>confirm(true)}/>
      <Inputs/>
      <p>Activation replaces any existing recovery authority for this wallet.</p>
      <button className="btn primary" disabled={busy||!saved}>Verify and activate with passkey</button>
      <button type="button" className="btn" disabled={busy} onClick={()=>stage(undefined)}>Cancel</button>
    </form>}
  </section>
}

export function RestoreKit({cancel}:{cancel:()=>void}){
  const [payload,show]=useState<Payload>()
  const [daily,save]=useState<unknown>()
  const [saved,confirm]=useState(false)
  const [error,report]=useState('')
  const [busy,set]=useState(false)
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(busy)return
    set(true);report('')
    try{
      if(!payload){
        const fields=new FormData(e.currentTarget)
        const kit=await readKit(fields)
        save(await lockStorage(kit.account.userId,kit.storage,phrase(fields)))
        show(kit)
      }else if(saved){
        await recoverAccount(payload.account)
        sessionStorage.setItem('zweb.restore',payload.account.userId)
        location.hash='/security'
        location.reload()
      }
    }catch{report(payload?'Passkey replacement was not confirmed. Try signing in with the new passkey before retrying.':'Check the service address, archive, two different shares and matching passphrases of at least 14 characters.')}
    finally{set(false)}
  }
  const identity=payload?.identity
  let valid=false
  if(identity)try{verifyIdentity(identity);valid=true}catch{}
  return <form method="dialog" className="stack recovery-kit" autoComplete="off" onSubmit={submit}>
    <h1>Recover wallet</h1>
    {!payload?<>
      <p>Use your archive and two wallet shares on the original service. Choose a new passphrase for your daily key.</p>
      <Inputs/><Phrase/>
      <button className="btn primary" disabled={busy}>Open wallet archive</button>
    </>:<>
      <p>Wallet on {location.origin}</p><code>{payload.account.userId}</code>
      <p>Save your daily key before continuing. You can recover files independently of account access.</p>
      <Files items={[[ 'daily-key',daily ]]} done={()=>confirm(true)}/>
      {identity&&(valid?<><p>Compare this DID with your latest independently retained history. Use DID &amp; keys → Recover identity after sign-in. Do not rotate from a stale copy.</p>
        <code>{identity.bundle.did}</code>
        <Files items={[['history',identity.bundle],...identity.shares.map((s,i):[string,unknown]=>['did-share-'+(i+1),s])]}/>
      </>:<p role="alert">Archived DID is invalid or stale. Use your latest separate DID kit.</p>)}
      <p>Create a new passkey, then confirm possession. This removes all prior passkeys and sessions and consumes recovery authorization. Enroll a replacement kit afterward. This action does not rotate your DID or grant new offices.</p>
      <p>If you enabled hybrid approvals, have your separate signing device ready. Your wallet archive does not contain these keys.</p>
      <button disabled={busy||!saved} className="btn primary">Replace all passkeys</button>
    </>}
    {error&&<p role="alert">{error}</p>}
    <button type="button" disabled={busy} className="btn" onClick={cancel}>Cancel</button>
  </form>
}
