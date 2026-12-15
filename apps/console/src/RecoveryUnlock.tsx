import {useState} from 'react'
import {unlockStorage} from '../../../packages/identity/wallet-archive.ts'

export async function readJSON(file:FormDataEntryValue|null,limit=16384):Promise<unknown> {
  if(!(file instanceof File) || !file.size || file.size>limit)throw Error('Choose a valid wallet file.')
  try{return JSON.parse(await file.text())}
  catch{throw Error('Use the original JSON file.')}
}

export function RecoveryUnlock({wallet,onSecret}:{wallet:string,onSecret:(secret:string)=>void}){
  const [error,report]=useState(false)
  const [busy,set]=useState(false)
  return <form method="dialog" autoComplete="off" className="stack" onSubmit={async event=>{
    event.preventDefault()
    if(busy)return
    const form=event.currentTarget
    const fields=new FormData(form)
    report(false);set(true)
    try{
      const secret=await unlockStorage(wallet,await readJSON(fields.get('daily')),String(fields.get('phrase')))
      form.reset()
      onSecret(secret)
    }catch{report(true)}finally{set(false)}
  }}>
    <p>Use the daily key from your <a href="#/security">wallet recovery kit</a>.</p>
    <label>Daily key<input type="file" name="daily" accept=".json" required/></label>
    <label>Daily key passphrase<input type="password" name="phrase" autoComplete="off" required/></label>
    {error&&<p role="alert">Check the daily key, wallet and passphrase.</p>}
    <div><button disabled={busy} className="btn">Unlock daily key</button></div>
  </form>
}
