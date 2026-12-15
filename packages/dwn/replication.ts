import {deliveryProvider,fanout,fingerprint,recordID,verifyReceipt,type Grant,type RecordItem,type Scope} from './index.ts'

export type Download=RecordItem & {ciphertext:string}
// The adapter retains its own session. No cookie crosses provider boundaries.
export type Reader=Scope & {read:(id:string,signal:AbortSignal)=>Promise<Download>}
export type Destination=Reader & {grant:Grant}

function validate(readers:Reader[],required:number,timeoutMs:number) {
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>120000||
     !Number.isSafeInteger(required)||required<1||required>readers.length||readers.length>16)
    throw Error('Invalid read policy.')
  const origins=new Set<string>(),keys=new Set<string>()
  for(const r of readers){
    const url=new URL(r.origin)
    const key=fingerprint(r.publicKeyJwk)
    if(!r.account||url.origin!==r.origin||!(url.protocol==='https:'||url.protocol==='http:'&&url.hostname==='localhost')||
       origins.has(r.origin)||keys.has(key))throw Error('Choose distinct pinned storage providers.')
    origins.add(r.origin)
    keys.add(key)
  }
}

// Recovery is explicit for a known immutable ciphertext ID. A tombstone on
// one node never authorizes background repair or deletion on a different node.
export async function recoverReplicas(id:string,readers:Reader[],required:number,timeoutMs=10000){
  if(!/^sha256:[0-9a-f]{64}$/.test(id))throw Error('Invalid record identifier.')
  validate(readers,required,timeoutMs)
  const results=await Promise.allSettled(readers.map(async reader=>{
    const controller=new AbortController()
    let timer:ReturnType<typeof setTimeout>|undefined
    try {
      const deadline=new Promise<never>((_,reject)=>{
        timer=setTimeout(()=>{controller.abort();reject(Error('Replica unavailable.'))},timeoutMs)
      })
      const row=await Promise.race([reader.read(id,controller.signal),deadline])
      if(row.id!==id||row.deleted||recordID(row.ciphertext)!==id||
        row.bytes!==Math.floor(row.ciphertext.length*3/4)||row.bytes<48||row.bytes>524288)
        throw Error('Invalid replica.')
      await verifyReceipt(row,reader)
      return row
    } finally {clearTimeout(timer)}
  }))
  const rows=results.flatMap(r=>r.status==='fulfilled'?[r.value]:[])
  if(rows.length<required)throw Error('Insufficient verified replicas.')
  return {id,ciphertext:rows[0].ciphertext,receipts:rows.map(r=>r.receipt),
    failed:readers.filter((_,i)=>results[i].status==='rejected').map(r=>r.origin)}
}

// Never retire a source. Each copied replica must independently acknowledge
// the write AND return the same signed version and digest under a read session.
export async function migrateReplicas(id:string,sources:Reader[],targets:Destination[],
  policy:{sources:number,targets:number,timeoutMs?:number}){
  const timeout=policy.timeoutMs??10000
  validate(sources,policy.sources,timeout)
  validate(targets,policy.targets,timeout)
  for(const target of targets){
    if(target.grant.id!==id||sources.some(s=>s.origin===target.origin||
      fingerprint(s.publicKeyJwk)===fingerprint(target.publicKeyJwk)))throw Error('Invalid migration destination.')
  }
  const providers=targets.map(t=>deliveryProvider(t,t.grant))
  const source=await recoverReplicas(id,sources,policy.sources,timeout)
  const written=await fanout(source.ciphertext,providers,policy.targets,timeout)
  const acknowledged=targets.filter(t=>written.receipts.some(r=>r.body.origin===t.origin))
  const confirmed=await Promise.allSettled(acknowledged.map(async target=>{
    const [receipt]=(await recoverReplicas(id,[target],1,timeout)).receipts
    const saved=written.receipts.find(r=>r.body.origin===target.origin)
    if(saved?.signature!==receipt.signature)throw Error('Stored version changed.')
    return receipt
  }))
  const receipts=confirmed.flatMap(r=>r.status==='fulfilled'?[r.value]:[])
  return {id,met:receipts.length>=policy.targets,sources:source.receipts,unavailable:source.failed,receipts,
    failed:targets.filter(t=>!receipts.some(r=>r.body.origin===t.origin)).map(t=>t.origin)}
}
