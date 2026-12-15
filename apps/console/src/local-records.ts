// The local DWN stores exactly the opaque records used by replicas. A receipt
// from this key attests local custody only. Each provider has its own pinned key.
import {hkdf} from '@noble/hashes/hkdf'
import {sha384} from '@noble/hashes/sha2'
import {bytes,hash} from '../../../packages/kernel/index.ts'
import {fingerprint,recordID,verifyReceiptSync,type Scope,type RecordItem} from '../../../packages/dwn/index.ts'
import {storedBytes} from '../../../packages/dwn/drive.ts'
import {verifyAuthority,deviceKey,sign,verify,decode,encode,type Rights} from '../../../packages/wallet/authority.ts'
import type {Wallet} from './local-vault'

type Action='info'|'list'|'read'|'start'|'part'|'cancel'|'batch'
type Body=Record<string,unknown>
type Mode='write'|'delete'
type Row=RecordItem&{prefix?:string}
type Job={
  transfer:string,mode:Mode,request:string,device:string,inbound:boolean,
  cursor:number,count:number,bytes:number,received:number,next:string|null,
  last:string|null,commitment:string,expires:number
}
type State={epoch:string,policy:string,head:number,usedBytes:number,job?:Job}
type Signed={state:State,signature:string}
type Store={
  scope:Scope,key:Uint8Array,device:string,inbound:boolean,require:(right:Rights)=>void,
  active:()=>void,state:State,records:IDBObjectStore,blobs:IDBObjectStore,pending:IDBObjectStore
}
type Change={id:string,bytes:number,ciphertext?:string,remote?:RecordItem}

const dbName='zweb.local-records/1'
const transferIdle=3600000,maxRecords=256,maxPartBytes=32*1024*1024
const invalid='Invalid local record request.'
const corrupt='Local records failed integrity verification.'
const denied='This device cannot perform that storage operation.'
const stale='Wallet permissions changed. Unlock this wallet again.'
const digest=(s:unknown):s is string=>typeof s==='string'&&/^sha256:[0-9a-f]{64}$/.test(s)
const integer=(n:unknown):n is number=>typeof n==='number'&&Number.isSafeInteger(n)&&n>=0
function check(ok:unknown,why=invalid):asserts ok {if(!ok)throw Error(why)}
function exact(body:Body,...names:string[]){
  check(Object.keys(body).length===names.length&&names.every(k=>Object.hasOwn(body,k)))
}
function unlocked(wallet:Wallet){
  check(!wallet.locked&&wallet.seed.length===32&&wallet.seed.some(Boolean)&&
    wallet.files.length===32&&wallet.files.some(Boolean),'Unlock this wallet first.')
}
// Keep the local receipt key stable through device and controller rotations.
// Never use the file key directly as a signing seed.
function receiptKey(wallet:Wallet){
  unlocked(wallet)
  return hkdf(sha384,wallet.files,bytes([dbName,location.origin,wallet.did]),bytes('receipts'),32)
}
function scopeOf(wallet:Wallet,key:Uint8Array):Scope{
  return {account:wallet.did,origin:location.origin,publicKeyJwk:{kty:'AKP',alg:'ML-DSA-65',pub:deviceKey(key)}}
}
export function localScope(wallet:Wallet):Scope{
  const key=receiptKey(wallet)
  try {return scopeOf(wallet,key)}
  finally {key.fill(0)}
}

function request<T>(op:IDBRequest<T>){
  return new Promise<T>((resolve,reject)=>{
    op.onsuccess=()=>resolve(op.result)
    op.onerror=()=>reject(op.error)
  })
}
function open(){
  const op=indexedDB.open(dbName,1)
  op.onupgradeneeded=()=>{
    op.result.createObjectStore('state')
    op.result.createObjectStore('blobs')
    for(const name of ['records','pending']){
      const store=op.result.createObjectStore(name)
      store.createIndex('order',['receipt.body.account','seq'],{unique:true})
    }
  }
  return request(op)
}
const range=(did:string,after=0)=>IDBKeyRange.bound([did,after],[did,Infinity],true)
const stateBody=(scope:Scope,state:State)=>[dbName,scope.origin,scope.account,state]

// One serializable transaction per operation, including validation, publication
// and cursor advancement. Only await IDB requests inside the transaction.
async function run<T>(wallet:Wallet,inbound:boolean,work:(s:Store)=>Promise<T>){
  unlocked(wallet)
  const authority=wallet.authority,device=deviceKey(wallet.seed)
  const {policy,digest:current}=verifyAuthority(authority)
  const rights=policy.devices.find(d=>d.key===device)?.rights
  check(policy.did===wallet.did&&rights,denied)
  function active(){
    unlocked(wallet)
    check(wallet.authority===authority,stale)
  }
  const db=await open()
  let key:Uint8Array|undefined
  try {
    key=receiptKey(wallet)
    const scope=scopeOf(wallet,key)
    const tx=db.transaction(['state','records','pending','blobs'],'readwrite',{durability:'strict'})
    const finished=new Promise<void>((resolve,reject)=>{
      tx.oncomplete=()=>resolve()
      tx.onabort=()=>reject(tx.error??Error('Local storage transaction aborted.'))
    })
    try {
      const states=tx.objectStore('state')
      const saved:Signed|undefined=await request(states.get(wallet.did))
      active()
      const state:State=saved?.state??{epoch:policy.head,policy:current,head:0,usedBytes:0}
      if(saved)check(verify(scope.publicKeyJwk.pub,stateBody(scope,state),saved.signature),corrupt)
      const before=hash(state)
      const store:Store={
        scope,key,device:hash(device),inbound,active,state,
        require:right=>check(rights.includes(right),denied),
        records:tx.objectStore('records'),pending:tx.objectStore('pending'),blobs:tx.objectStore('blobs')
      }
      const changed=state.policy!==current
      if(changed){
        check(state.epoch===policy.head
          ?authority.events.some(event=>hash(event)===state.policy)
          :authority.bundle.events.some(event=>JSON.parse(event.raw).d===state.epoch),stale)
        state.epoch=policy.head
        state.policy=current
      }
      if(state.job&&(changed||state.job.expires<=Date.now()))await discard(store)
      const result=await work(store)
      active()
      if(!saved||hash(state)!==before){
        const signature=sign(key,stateBody(scope,state))
        await request(states.put({state,signature},wallet.did))
      }
      active()
      await finished
      active()
      return result
    } catch(error) {
      try {tx.abort()} catch {/* transaction already aborted */}
      await finished.catch(()=>{})
      throw error
    }
  } finally {key?.fill(0);db.close()}
}

function verified(row:RecordItem,scope:Scope){
  check(digest(row.id)&&row.bytes>=48,corrupt)
  verifyReceiptSync(row,scope)
}
async function current(s:Store,id:string){
  const row:Row|undefined=await request(s.records.get([s.scope.account,id]))
  s.active()
  if(row){
    verified(row,s.scope)
    check(row.id===id&&row.seq<=s.state.head,corrupt)
  }
  return row
}
async function list(s:Store,body:Body){
  s.require('read')
  check(Object.keys(body).every(k=>k==='after'||k==='limit'))
  const {after=0,limit=100}=body,{head,usedBytes}=s.state
  check(integer(after)&&after<=head&&integer(limit)&&limit>=1&&limit<=100)
  const items:Row[]=await request(s.records.index('order').getAll(range(s.scope.account,after),limit+1))
  const more=items.length>limit
  if(more)items.pop()
  let cursor=after
  for(const item of items){
    verified(item,s.scope)
    check(item.seq>cursor&&item.seq<=head,corrupt)
    cursor=item.seq
  }
  check(more||cursor===head,corrupt)
  return {items,more,cursor,head,publicKeyJwk:s.scope.publicKeyJwk,storageMode:'self-hosted' as const,quotaBytes:null,usedBytes}
}
function selection(values:unknown):asserts values is string[]{
  check(Array.isArray(values)&&values.length>0&&values.length<=maxRecords&&
    values.every(v=>typeof v==='string')&&new Set(values).size===values.length)
}
async function read(s:Store,body:Body){
  s.require('read')
  const single=Object.hasOwn(body,'id')
  exact(body,single?'id':'ids')
  const ids=single?[body.id]:body.ids
  selection(ids)
  const items=[]
  let bytes=0
  for(const id of ids){
    check(digest(id))
    const row=await current(s,id)
    check(row&&!row.deleted,'The encrypted record is unavailable on this device.')
    check((bytes+=row.bytes)<=maxPartBytes)
    const ciphertext:string=await request(s.blobs.get([s.scope.account,id]))
    check(typeof ciphertext==='string'&&storedBytes(ciphertext)===row.bytes&&recordID(ciphertext)===id,corrupt)
    items.push({...row,ciphertext})
  }
  return single?items[0]:{items}
}

function authorize(s:Store,mode:Mode){
  check(mode==='write'||mode==='delete')
  check(!s.inbound||mode==='write',denied)
  s.require(s.inbound?'read':mode)
}
function changes(mode:Mode,values:unknown):Change[]{
  selection(values)
  let total=0
  return values.map(value=>{
    if(mode==='delete'){
      check(digest(value))
      return {id:value,bytes:0}
    }
    const bytes=storedBytes(value)
    check(bytes>=48&&bytes<=524288&&(total+=bytes)<=maxPartBytes)
    return {id:recordID(value),bytes,ciphertext:value}
  })
}

async function change(s:Store,c:Change,staging?:Job):Promise<Row>{
  const {id,ciphertext,remote}=c,deleted=ciphertext===undefined
  const prior=await current(s,id)
  if(remote&&prior)check(remote.bytes===prior.bytes,corrupt)
  if(prior&&prior.deleted===deleted){
    check(!staging,'The selection includes an existing record.')
    return prior
  }
  check(!prior?.deleted,'A deleted record cannot be restored.')
  const source=prior??remote
  check(!deleted||source,'Unknown record selected for deletion.')
  const seq=s.state.head+1+(staging?.cursor??0)
  check(integer(seq))
  const at=new Date().toISOString()
  const row={id,seq,deleted,bytes:source?.bytes??c.bytes,createdAt:source?.createdAt??at}
  const {account,origin,publicKeyJwk}=s.scope
  const body={...row,profile:'zweb.storage/1' as const,account,origin,at}
  const item:Row={...row,receipt:{body,publicKeyJwk,signature:sign(s.key,body)}}
  if(ciphertext!==undefined){
    item.prefix=encode(decode(ciphertext.slice(0,12)).subarray(0,8))
    await request(s.blobs.add(ciphertext,[account,id]))
  }
  if(staging){
    await request(s.pending.add(item,[account,id]))
    staging.cursor++
    staging.received+=c.bytes
    staging.commitment=hash([staging.commitment,item])
  }else await publish(s,item,!!prior)
  return item
}
async function publish(s:Store,item:Row,wasLive:boolean){
  check(item.seq===s.state.head+1,corrupt)
  const key=[s.scope.account,item.id]
  if(item.deleted)await request(s.blobs.delete(key))
  await request(s.records.put(item,key))
  s.state.head=item.seq
  s.state.usedBytes+=item.deleted?(wasLive?-item.bytes:0):item.bytes
  check(integer(s.state.usedBytes),corrupt)
}

// The blobs already live at their final keys. Only signed metadata is moved
// in the final transaction, so a folder never has to fit into memory.
async function drain(s:Store,job:Job,commit:boolean){
  let commitment=job.request,count=0
  const base=s.state.head
  const index=s.pending.index('order')
  for(;;){
    const rows:Row[]=await request(index.getAll(range(s.scope.account),100))
    if(!rows.length)break
    for(const item of rows){
      s.active()
      verified(item,s.scope)
      check(count<job.cursor&&item.seq===base+count+1&&item.deleted===(job.mode==='delete'),corrupt)
      commitment=hash([commitment,item])
      count++
      const key=[s.scope.account,item.id]
      if(commit)await publish(s,item,true)
      else if(!item.deleted)await request(s.blobs.delete(key))
      await request(s.pending.delete(key))
    }
  }
  check(count===job.cursor&&commitment===job.commitment,corrupt)
}
async function discard(s:Store){
  if(s.state.job?.next)await drain(s,s.state.job,false)
  delete s.state.job
}
function ack(s:Store,job:Job){
  return {transfer:job.transfer,cursor:job.cursor,done:job.next===null,head:s.state.head}
}
async function start(s:Store,body:Body){
  exact(body,'mode','transfer','provider','root','count','bytes')
  const {mode,transfer,provider,root,count,bytes}=body
  check(typeof transfer==='string'&&digest(root)&&provider===fingerprint(s.scope.publicKeyJwk))
  decode(transfer,32)
  check(mode==='write'||mode==='delete')
  authorize(s,mode)
  check(integer(count)&&count>0&&integer(count+s.state.head)&&integer(bytes)&&
    (mode==='delete'?bytes===0:bytes>=48*count&&bytes<=524288*count))
  const request=hash(body),existing=s.state.job
  if(existing?.transfer===transfer){
    check(existing.request===request&&existing.device===s.device&&existing.inbound===s.inbound)
    return ack(s,existing)
  }
  await discard(s)
  const job=s.state.job={mode,transfer,request,device:s.device,inbound:s.inbound,cursor:0,
    count,bytes,received:0,next:root,last:null,commitment:request,expires:Date.now()+transferIdle}
  return ack(s,job)
}
async function part(s:Store,body:Body){
  const {transfer,cursor,next}=body,job=s.state.job
  check(job&&job.transfer===transfer&&job.device===s.device&&job.inbound===s.inbound,'This transfer is inactive.')
  authorize(s,job.mode)
  exact(body,'transfer','cursor','next',job.mode)
  check(integer(cursor)&&(next===null||digest(next)))
  const rows=changes(job.mode,body[job.mode])
  const part=hash(['zweb.drive.part/1',transfer,job.mode,cursor,rows.map(c=>[c.id,c.bytes]),next])
  if(job.last===part)return ack(s,job)
  const end=cursor+rows.length
  check(job.cursor===cursor&&part===job.next&&end<=job.count&&(end===job.count)===(next===null),
    'This part does not match the approved transfer.')
  for(const row of rows)await change(s,row,job)
  check(job.received<=job.bytes&&(next!==null||job.received===job.bytes))
  if(next===null)await drain(s,job,true)
  job.last=part
  job.next=next
  job.expires=Date.now()+transferIdle
  return ack(s,job)
}
async function cancel(s:Store,body:Body){
  exact(body,'transfer')
  const job=s.state.job
  check(typeof body.transfer==='string')
  decode(body.transfer,32)
  if(job?.transfer===body.transfer&&job.next){
    check(job.device===s.device&&job.inbound===s.inbound,denied)
    authorize(s,job.mode)
    await discard(s)
  }
  return {cancelled:true as const}
}
async function batch(s:Store,body:Body){
  const mode=Object.hasOwn(body,'write')?'write':'delete'
  exact(body,mode)
  authorize(s,mode)
  const rows=changes(mode,body[mode]),items:Row[]=[]
  await discard(s)
  for(const row of rows)items.push(await change(s,row))
  return {items}
}

type Read=Row&{ciphertext:string}
type Replies={
  info:Scope,list:Awaited<ReturnType<typeof list>>,read:Read|{items:Read[]},
  start:ReturnType<typeof ack>,part:ReturnType<typeof ack>,cancel:{cancelled:true},batch:{items:Row[]}
}
export type LocalReply<A extends Action,B extends Body=Body>=A extends 'read'
  ?B extends {id:string}?Read:B extends {ids:string[]}?{items:Read[]}:Replies['read']
  :Replies[A]

function invoke<A extends Action,B extends Body=Body>(
  wallet:Wallet,inbound:boolean,action:A,body?:B
):Promise<LocalReply<A,B>>
async function invoke(wallet:Wallet,inbound:boolean,action:Action,body:Body={}):Promise<Replies[Action]>{
  return run(wallet,inbound,async s=>{
    switch(action){
      case 'info':exact(body);return s.scope
      case 'list':return list(s,body)
      case 'read':return read(s,body)
      case 'start':return start(s,body)
      case 'part':return part(s,body)
      case 'cancel':return cancel(s,body)
      case 'batch':return batch(s,body)
      default:throw Error(invalid)
    }
  })
}
export const local=<A extends Action,B extends Body=Body>(wallet:Wallet,action:A,body?:B)=>invoke(wallet,false,action,body)
// The replica adapter verifies incoming receipts and ciphertext commitments.
// A read-only device can cache these without gaining remote write authority.
export const ingest=<A extends Action,B extends Body=Body>(wallet:Wallet,action:A,body?:B)=>invoke(wallet,true,action,body)
export async function importDeleted(wallet:Wallet,rows:RecordItem[]):Promise<void>{
  check(Array.isArray(rows)&&rows.length<=maxRecords)
  if(!rows.length)return
  const incoming=structuredClone(rows)
  await run(wallet,true,async s=>{
    s.require('read')
    selection(incoming.map(row=>row.id))
    const {services}=wallet.authority.events.at(-1)!.body
    for(const item of incoming){
      const {publicKeyJwk,body:{origin}}=item.receipt
      check(item.deleted&&services.some(service=>service.origin===origin&&service.pin===fingerprint(publicKeyJwk)),
        'Unrecognized deletion receipt.')
      verified(item,{origin,publicKeyJwk,account:s.scope.account})
    }
    await discard(s)
    for(const remote of incoming)await change(s,{id:remote.id,bytes:0,remote})
  })
}
