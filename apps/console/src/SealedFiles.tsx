// Transport the exact zweb-seal output. The pinned bytes are authenticated by
// the offline recipient, who retains the key, sender, policy and context.
import {useState,type FormEvent} from 'react'
import {Download,Upload} from 'lucide-react'
import {recordID,verifyReceipt,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {command} from './session'
import {errorMessage} from './errors'

const profile='zweb.ml-kem-768.ml-dsa-65.hkdf-sha384.aes256gcm/1'
const limit=512*1024

function encoded(data:Uint8Array){
 let raw=''
 for(let i=0;i<data.length;i+=8192)raw+=String.fromCharCode(...data.subarray(i,i+8192))
 return btoa(raw).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}

async function checkEnvelope(bytes:Uint8Array<ArrayBuffer>,pin:File){
 if(bytes.length>limit)throw Error('Choose a sealed envelope up to 512 KiB.')
 if(pin.size!==98)throw Error('Choose the separate checkpoint file created by zweb-seal.')
 const sum=await crypto.subtle.digest('SHA-384',bytes)
 const digest=Array.from(new Uint8Array(sum),b=>b.toString(16).padStart(2,'0')).join('')
 if(await pin.text()!==JSON.stringify(digest))throw Error('Checkpoint mismatch. Check the record and its version.')
 // Check canonical transport shape, including duplicate or unknown fields.
 // Never accept bare data, a recipient certificate or a key backup.
 try{
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)
  const {ciphertext,encapsulation,nonce,profile:suite,signature}=JSON.parse(text)
  const valid=(s:unknown,n:number)=>typeof s==='string'&&s.length===n&&/^[0-9a-f]+$/.test(s)
  if(suite===profile&&valid(encapsulation,1088*2)&&valid(nonce,24)&&valid(signature,3309*2)
     &&typeof ciphertext==='string'&&ciphertext.length>=32&&ciphertext.length%2===0&&valid(ciphertext,ciphertext.length)
     &&text===JSON.stringify({ciphertext,encapsulation,nonce,profile,signature}))return
 }catch{/* Same error for invalid JSON and unrecognized profiles. */}
 throw Error('Expected a sealed ML-KEM-768 envelope created by zweb-seal.')
}

type Props={
 scope:Scope
 records:RecordItem[]
 disabled:boolean
 full:boolean
 refresh:()=>Promise<void>
 read:(item:RecordItem)=>Promise<string>
 save:(name:string,blob:Blob)=>void
}
export default function SealedFiles({scope,records,disabled,full,refresh,read,save}:Props){
 const [busy,setBusy]=useState(false)
 const [result,setResult]=useState<{ok:boolean,message:string}>()
 async function submit(event:FormEvent<HTMLFormElement>,upload:boolean){
  event.preventDefault()
  if(disabled||busy)return
  const form=event.currentTarget
  const fields=new FormData(form)
  setBusy(true);setResult(undefined)
  try{
   const pin=fields.get('pin')
   if(!(pin instanceof File))throw Error('Choose a checkpoint file.')
   if(upload){
    const file=fields.get('envelope')
    if(!(file instanceof File)||file.size>limit)throw Error('Choose a sealed envelope up to 512 KiB.')
    const bytes=new Uint8Array(await file.arrayBuffer())
    await checkEnvelope(bytes,pin)
    const ciphertext=encoded(bytes)
    const item:RecordItem=await command('/api/dwn/write',{ciphertext})
    if(item.id!==recordID(ciphertext)||item.deleted||item.bytes!==bytes.length)throw Error('Unexpected storage receipt.')
    await verifyReceipt(item,scope)
    setResult({ok:true,message:'Sealed envelope saved as record '+item.seq+'. Keep your checkpoint separately.'})
    await refresh()
   }else{
    const item=records.find(row=>row.id===fields.get('id'))
    if(!item)throw Error('Select a sealed record.')
    // read checks the storage signature and the record ID independently.
    const body=await read(item)
    const bytes=Uint8Array.from(atob(body.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
    await checkEnvelope(bytes,pin)
    save(item.id.slice(7)+'.sealed',new Blob([bytes],{type:'application/octet-stream'}))
    setResult({ok:true,message:'Checkpoint matched. Use zweb-seal restore offline to verify the sender and decrypt.'})
   }
   form.reset()
  }catch(error){setResult({ok:false,message:errorMessage(error)})}
  finally{setBusy(false)}
 }
 const locked=disabled||busy
 return <details className="card">
  <summary>Exchange sealed packages</summary>
  <div className="stack">
   <p>Use <code>zweb-seal</code> offline to exchange an encrypted package with another device. The recipient key uses ML-KEM-768 and the sender signs with ML-DSA-65. Only the envelope and its separate SHA-384 checkpoint are needed here.</p>
   <p>The browser checks the checkpoint. The recipient verifies the sender offline. The provider can see the envelope size, encryption method and upload time.</p>
   <form method="dialog" className="stack" onChange={()=>setResult(undefined)} onSubmit={e=>void submit(e,true)}>
    <div className="z-storage-pair">
     <label>Sealed envelope<input type="file" required disabled={locked||full} name="envelope"/></label>
     <label>Upload checkpoint<input type="file" required disabled={locked||full} name="pin"/></label>
    </div>
    <div className="page-head"><p>512 KiB envelope limit</p>
     <button className="btn primary" disabled={locked||full}><Upload size={16}/>Upload sealed envelope</button>
    </div>
   </form>
   {records.length>0&&<form method="dialog" className="stack" onChange={()=>setResult(undefined)} onSubmit={e=>void submit(e,false)}>
    <p>Choose the record by number. Use the original checkpoint from your own backup. The downloaded envelope stays encrypted.</p>
    <div className="z-storage-pair">
     <label>Stored record<select name="id" required defaultValue="" disabled={locked}>
      <option value="">Select record</option>
      {records.map(item=><option key={item.id} value={item.id}>Record {item.seq} · {item.id.slice(7,19)}</option>)}
     </select></label>
     <label>Restore checkpoint<input type="file" required disabled={locked} name="pin"/></label>
    </div>
    <div className="row"><button className="btn" disabled={locked}><Download size={16}/>Download sealed envelope</button></div>
   </form>}
   {result&&<p role={result.ok?'status':'alert'}>{result.message}</p>}
  </div>
 </details>
}
