import {useEffect,useState,type FormEvent} from 'react'
import {hash} from '../../../packages/kernel/index.ts'
import {ceremony} from './session'
import {open,seal} from '../../../packages/identity/wallet-archive.ts'
import {confirmStorageBackup,disableRecovery,enrollRecovery,recoverAccount,recoveryStatus} from './account-recovery'
import {exportStorage,restoreStorage,storageKey} from './device-keys'
import {createRecovery,validateBackup,type WalletBackup} from './wallet-backup'

async function readJSON(file:FormDataEntryValue|null,limit=16384):Promise<unknown>{
  if(!(file instanceof File)||!file.size||file.size>limit)throw Error('Choose an original recovery file.')
  return JSON.parse(await file.text())
}

async function readKit(fields:FormData){
  const archive=await readJSON(fields.get('archive'),3*1024*1024)
  const parts=await Promise.all(['one','two'].map(name=>readJSON(fields.get(name))))
  return validateBackup(await open(archive,parts),location.origin)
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
    <label>Recovery archive<input type="file" required name="archive" accept=".json"/></label>
    <label>First recovery share<input type="file" required name="one" accept=".json"/></label>
    <label>Second recovery share<input type="file" required name="two" accept=".json"/></label>
  </>
}

type Pending={digest:string,files:[string,unknown][]}

export function EnrollKit({wallet}:{wallet:string}){
  const [status,update]=useState<boolean>()
  const [pending,stage]=useState<Pending>()
  const [missing,setMissing]=useState<boolean>()
  const [busy,set]=useState(false)
  const [saved,confirm]=useState(false)
  const [error,report]=useState('')
  const [notice,say]=useState('')
  useEffect(()=>{
    let live=true
    recoveryStatus().then(r=>{if(live)update(r.enabled)}).catch(()=>{if(live)report('Unable to check recovery status.')})
    storageKey(wallet).then(()=>{if(live)setMissing(false)}).catch(()=>{if(live)setMissing(true)})
    return ()=>{live=false}
  },[wallet])
  async function execute(action:()=>Promise<void>,failure:string){
    if(busy)return
    set(true);report('');say('')
    try{await action()}catch{report(failure)}finally{set(false)}
  }
  function restoreFiles(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=new FormData(e.currentTarget)
    void execute(async()=>{
      const backup=await readKit(fields)
      await confirmStorageBackup(backup,wallet)
      await restoreStorage(wallet,backup.storage)
      setMissing(false)
      say('Storage restored on this device. Link a second device to keep access to your files.')
    },'Could not verify or save your storage key. Use your active kit or the one that last restored this account.')
  }
  function prepare(){
    void execute(async()=>{
      // A one-time approval for local export cannot authorize any service
      // command. Discard the approval ID and sign the activation separately.
      const digest=hash(['zweb.wallet.archive/1',location.origin,wallet,crypto.randomUUID()])
      const {approvalId}=await ceremony('approve',{digest})
      if(!approvalId)throw Error()
      const payload=createRecovery(location.origin,wallet,await exportStorage(wallet))
      const {archive,shares}=await seal(payload)
      stage({digest:hash(payload),files:[['wallet-archive',archive],
        ...shares.map((share,i):[string,unknown]=>['wallet-share-'+(i+1),share])]})
      confirm(false)
    },'Could not prepare a kit. Confirm with your passkey on the device where you can open your files.')
  }
  function activate(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=new FormData(e.currentTarget)
    void execute(async()=>{
      if(!pending||!saved)throw Error()
      const restored=await readKit(fields)
      if(hash(restored)!==pending.digest)throw Error()
      await enrollRecovery(restored)
      update(true);stage(undefined)
      say('Account recovery enabled. Move each share to a different secure place and remove extra copies.')
    },'Recovery was not confirmed. Select the new archive and two different shares, then approve with a current passkey. Refresh to check status before replacing it.')
  }
  return <section className="card stack recovery-kit">
    <h2>Optional recovery kit</h2>
    <p>This kit restores only your workspace account at <b>{location.origin}</b>. Your local wallet has its own recovery settings. If you still have a signed-in device, use <b>Set up another device</b> above to keep your existing passkeys.</p>
    <p>Recovery on this service is {status===undefined?'unconfirmed':status?'enabled':'disabled'}. Anyone with your archive and two of its three shares can unlock your files and start replacing your passkeys. Keep each share in a separate secure place.</p>
    <p>The archive protects your workspace storage and recovery keys. Back up encrypted files, independent signing keys and organization keys separately. Never send a share to support.</p>
    {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {status!==undefined&&missing&&<form method="dialog" className="stack" onSubmit={restoreFiles}>
      <h3>Restore files from recovery kit</h3>
      <p>This browser cannot open your storage key. Use your active kit or the one that last replaced your passkeys. This restores file access on this device and leaves your sign-in settings unchanged.</p>
      <Inputs/>
      <button className="btn primary" disabled={busy}>Restore storage key</button>
    </form>}
    {status!==undefined&&missing===false&&!pending&&<>
      <details><summary>{status?'Replace recovery kit':'Set up account recovery'}</summary>
        <p>Confirm with your passkey to make an encrypted archive and three recovery shares. This device generates a new ML-DSA-65 recovery key for each kit. Only the public key and proof go to this service.</p>
        <button className="btn" type="button" onClick={prepare} disabled={busy}>Prepare recovery kit</button>
      </details>
    </>}
    {status&&!pending&&<details><summary>Disable account recovery</summary>
        <p>Disabling or replacing a kit blocks account recovery with it. Old kits can still decrypt files protected by the same storage key.</p>
        <button className="btn danger" disabled={busy} onClick={()=>execute(async()=>{
          await disableRecovery();update(false);say('Account recovery disabled.')
        },'Could not confirm deactivation. Refresh to check status.')}>Disable with passkey</button></details>}
    {pending&&<form className="stack" method="dialog" onSubmit={activate}>
      <p>Save all four files outside synced folders. Keep the shares apart. Select your new archive and two shares below to test them before activation.</p>
      <Files items={pending.files} done={()=>confirm(true)}/>
      <Inputs/>
      <p>Activation replaces any existing recovery authority for this workspace account.</p>
      <button className="btn primary" disabled={busy||!saved}>Verify and activate with passkey</button>
      <button type="button" className="btn" disabled={busy} onClick={()=>{stage(undefined);report('')}}>Cancel</button>
    </form>}
  </section>
}

export function RestoreKit({cancel}:{cancel:()=>void}){
  const [payload,show]=useState<WalletBackup>()
  const [replaced,markReplaced]=useState(false)
  const [error,report]=useState('')
  const [busy,set]=useState(false)
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(busy)return
    set(true);report('')
    let confirmed=replaced
    try{
      if(!payload){
        show(await readKit(new FormData(e.currentTarget)))
        return
      }
      if(!confirmed){
        await recoverAccount(payload)
        confirmed=true
        markReplaced(true)
      }
      await restoreStorage(payload.account.userId,payload.storage)
      location.hash='/security'
      location.reload()
    }catch{
      report(confirmed?'Passkeys replaced. This browser could not restore the storage key. Keep this page open and your kit safe, then retry.':
        payload?'Passkey replacement was not confirmed. Try signing in with the new passkey before retrying.':
        'Check the original service address, archive and two different shares.')
    }finally{set(false)}
  }
  return <form method="dialog" className="stack recovery-kit" autoComplete="off" onSubmit={submit}>
    <h1>Recover workspace account</h1>
    {!payload?<>
      <p>Use the archive and two shares you saved for <b>{location.origin}</b> if you’ve lost access to every device. If you can still sign in elsewhere, choose <b>Link this device</b> instead.</p>
      <p>To recover your independent DID, return to your <a href="/">local wallet</a>.</p>
      <Inputs/>
      <button className="btn primary" disabled={busy}>Open recovery archive</button>
    </>:<>
      <p>Workspace account at {location.origin}</p><code>{payload.account.userId}</code>
      {!replaced&&<>
        <p>Create a new passkey and confirm it to restore access to your workspace files on this device. This removes all prior passkeys and sessions for this account and disables this kit. Link another device afterward.</p>
        <p>If you enabled witnessed approvals, have your separate signing device ready. Those keys stay separate from this kit.</p>
      </>}
      <button disabled={busy} className="btn primary">{replaced?'Retry storage restore':'Replace all passkeys'}</button>
    </>}
    {error&&<p role="alert">{error}</p>}
    {!replaced&&<button type="button" disabled={busy} className="btn" onClick={cancel}>Cancel</button>}
  </form>
}
