// These are high-water marks for authenticated full listings, never a source
// of delete authorization. Only the current provider response can supply that.
import {fingerprint,type RecordItem} from '../../../packages/dwn/index.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {validateServices,verifyAuthority,type Authority,type Service} from '../../../packages/wallet/authority.ts'

export type Snapshot={head:number,items:RecordItem[]}
type Withdrawal={service:Service,authority?:Authority}
type Reference={service:Service,epoch:number,seq:number,digest:string}
const database='zweb.local.replicas/1'
const histories='histories',pending='withdrawals'
const pageSize=128

function check(ok:unknown):asserts ok {
  if(!ok)throw Error('The provider returned an incomplete, conflicting or older record history.')
}

// An insert takes one sequence number, as does its only possible successor,
// a tombstone. A missing number must be the original insert of a tombstone
// later in this listing. It cannot hide a previously observed record.
export function checkHistory(next:Snapshot,prior?:Snapshot) {
  const head=prior?.head??0
  check(Number.isSafeInteger(next.head)&&next.head>=head)
  const known=new Map(prior?.items.map(row=>[row.id,row]))
  const seen=new Set<string>()
  let last=0,cursor=head,gaps=0
  for(const row of next.items){
    check(!seen.has(row.id)&&Number.isSafeInteger(row.seq)&&row.seq>last)
    seen.add(row.id)
    last=row.seq
    const old=known.get(row.id)
    if(old){
      known.delete(row.id)
      check(old.bytes===row.bytes&&old.createdAt===row.createdAt)
    }
    if(row.seq<=head){
      check(old&&old.seq===row.seq&&old.deleted===row.deleted&&
        old.receipt.body.at===row.receipt.body.at&&old.receipt.signature===row.receipt.signature)
      continue
    }
    gaps+=row.seq-cursor-1
    cursor=row.seq
    if(old)check(!old.deleted&&row.deleted)
    else if(row.deleted)check(--gaps>=0)
  }
  check(next.head===last&&!known.size&&!gaps)
}

// Project only the signed fields. In particular do not retain ciphertext,
// read prefixes, submission proofs or other material from a wire response.
export function metadata(did:string,service:Service,{head,items}:Snapshot):Snapshot {
  const key=items[0]?.receipt.publicKeyJwk
  if(key)check(fingerprint(key)===service.pin)
  return {head,items:items.map(({id,seq,bytes,createdAt,deleted,receipt})=>{
    const {publicKeyJwk,signature,body}=receipt
    const {profile,origin,account,at}=body
    check(key&&key.pub===publicKeyJwk.pub&&key.kty===publicKeyJwk.kty&&key.alg===publicKeyJwk.alg&&
      origin===service.origin&&account===did&&profile==='zweb.storage/1'&&
      id===body.id&&seq===body.seq&&bytes===body.bytes&&createdAt===body.createdAt&&deleted===body.deleted)
    const row={id,seq,bytes,createdAt,deleted}
    return {...row,receipt:{publicKeyJwk:{...key},signature,body:{profile,origin,account,at,...row}}}
  })}
}

function open(){
  return new Promise<IDBDatabase>((resolve,reject)=>{
    const request=indexedDB.open(database,1)
    request.onupgradeneeded=()=>{
      request.result.createObjectStore(histories)
      request.result.createObjectStore(pending)
    }
    request.onerror=()=>reject(Error('The local provider history is unavailable.'))
    request.onblocked=()=>reject(Error('Close other wallets to open the local provider history.'))
    request.onsuccess=()=>resolve(request.result)
  })
}

// Do the comparison and any update in the same transaction, including when
// multiple tabs complete a sync out of order. Return only after commit.
async function transact<T,R>(name:string,key:IDBValidKey|IDBKeyRange,mode:IDBTransactionMode,
  apply:(rows:T[],store:IDBObjectStore)=>R):Promise<R>{
  const db=await open()
  try{
    return await new Promise<R>((resolve,reject)=>{
      const tx=db.transaction(name,mode)
      const store=tx.objectStore(name)
      let result:R
      tx.oncomplete=()=>resolve(result)
      tx.onabort=()=>reject(Error('Could not read or save the local provider history.'))
      const request=store.getAll(key)
      request.onsuccess=()=>{
        try{result=apply(request.result,store)}
        catch(error){reject(error);tx.abort()}
      }
    })
  }finally{db.close()}
}

function history(did:string,{origin,pin}:Service,next?:Snapshot) {
  const key=[did,origin,pin]
  const range=IDBKeyRange.bound([...key,0],[...key,Infinity])
  return transact<Snapshot,Snapshot|undefined>(histories,range,next?'readwrite':'readonly',(pages,store)=>{
    const prior=pages.length?{head:pages[0].head,items:pages.flatMap(page=>page.items)}:undefined
    if(prior){
      check(pages.every(page=>page.head===prior.head))
      checkHistory(prior)
    }
    if(next){
      checkHistory(next,prior)
      if(next.head!==prior?.head){
        // Chunk the structured clones so large drives don't hit the browser's
        // per-value size limit. Record counts can grow but can never shrink.
        for(let i=0;i<Math.max(next.items.length,1);i+=pageSize)
          store.put({head:next.head,items:next.items.slice(i,i+pageSize)},[...key,i])
      }
    }
    return prior
  })
}

export async function previous(did:string,service:Service):Promise<Snapshot|undefined>{
  return history(did,service)
}
export async function remember(did:string,service:Service,snapshot:Snapshot):Promise<void>{
  await history(did,service,metadata(did,service,snapshot))
}

// Only a locator and digest belong in this queue. The signed policy and its
// private roster stay inside the encrypted wallet.
export function withdrawal(did:string,{origin,pin}:Service,authority:Authority):Reference {
  const {policy,digest}=verifyAuthority(authority)
  const match=(s:Service)=>s.origin===origin&&s.pin===pin
  if(policy.did!==did||policy.services.some(match)||!authority.events.at(-2)?.body.services.some(match))
    throw Error('Expected a signed withdrawal for this provider.')
  return {service:{origin,pin},epoch:authority.bundle.events.length,seq:policy.seq,digest}
}

// A retired node is entitled only to its final withdrawal. If the matching
// epoch isn't on this device, leave the notification pending without I/O.
export function recoverWithdrawal(did:string,{service,epoch,seq,digest}:Reference,epochs:Authority[]):Withdrawal {
  validateServices([service])
  const pinned=epochs.find(a=>a.bundle.did===did&&a.bundle.events.length===epoch)
  if(!pinned||!Number.isSafeInteger(seq)||seq<1||!pinned.events[seq]||hash(pinned.events[seq])!==digest)
    return {service}
  const authority={bundle:pinned.bundle,events:pinned.events.slice(0,seq+1)}
  withdrawal(did,service,authority)
  return {service,authority}
}
export async function withdrawals(did:string,epochs:Authority[]):Promise<Withdrawal[]>{
  const range=IDBKeyRange.bound([did],[did,[]])
  const rows=await transact<Reference,Reference[]>(pending,range,'readonly',rows=>rows)
  return rows.map(row=>recoverWithdrawal(did,row,epochs))
}
export async function queueWithdrawal(did:string,service:Service,authority:Authority):Promise<void>{
  const row=withdrawal(did,service,authority)
  const events=authority.events.map(event=>hash(event))
  const key=[did,service.origin,service.pin]
  await transact<Reference,void>(pending,key,'readwrite',([prior],store)=>{
    if(prior&&(prior.epoch>row.epoch||prior.epoch===row.epoch&&events[prior.seq]!==prior.digest))
      throw Error('Conflicting or older provider withdrawal.')
    store.put(row,key)
  })
}
export async function clearWithdrawal(did:string,service:Service,expected?:Authority):Promise<void>{
  const key=[did,service.origin,service.pin]
  const digest=expected&&withdrawal(did,service,expected).digest
  await transact<Reference,void>(pending,key,'readwrite',([prior],store)=>{
    if(prior&&(!expected||digest===prior.digest))store.delete(key)
  })
}
