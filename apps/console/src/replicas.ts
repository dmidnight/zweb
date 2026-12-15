// The unlocked device is the only coordinator. Each DWN has its own sequence,
// signed receipts and ordered transfers. A receipt is never an authorization.
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
import {manifestPrefix,openFileChunks,openManifest,storedBytes} from '../../../packages/dwn/drive.ts'
import {fingerprint,recordID,verifyReceipt,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {advance,deviceKey,encode,validateServices,verifyAuthority,type Authority,type Service} from '../../../packages/wallet/authority.ts'
import {catchup,info,invoke,ProviderUnavailable,type Page} from '../../../packages/wallet/provider.ts'
import {withLocalMutation} from './drive-lock'
import {local,localScope,ingest,importDeleted} from './local-records'
import type {Wallet} from './local-vault'
import {previous,remember,withdrawals,queueWithdrawal,clearWithdrawal} from './replica-ledger'

type Row=RecordItem&{prefix?:string}
type Index=Map<string,Row>
type Inventory={records:Index,head:number,unverified:Set<string>}
type Download=Row&{ciphertext:string}
type Ack={transfer:string,cursor:number,done:boolean,head:number}
type Endpoint={
  scope:Scope
  list:(after:number)=>Promise<Page>
  read:(ids:string[])=>Promise<{items:Download[]}>
  send:(action:'start'|'part'|'cancel',body:Record<string,unknown>)=>Promise<Ack|{cancelled:true}>
}
type Node=Endpoint&{service:Service}
type ReviewFile={name:string,size:number,sha256:string}
type HistoricalFile=ReviewFile&{ids:string[]}
type Candidate={node:Node,snapshot:Inventory,files:HistoricalFile[]}
type Review={digest:string,providers:string[],files:ReviewFile[]}
type Status={verified:number,total:number,message:string,policyOnly:boolean,pending:boolean}
const empty:Status={verified:0,total:0,message:'',policyOnly:false,pending:false}

function check(ok:unknown,message:string):asserts ok {if(!ok)throw Error(message)}
const contains=(services:Service[],s:Service)=>services.some(v=>v.origin===s.origin&&v.pin===s.pin)
const latest=(a:Authority)=>a.events.at(-1)!.body
function active(wallet:Wallet,a:Authority){
  check(!wallet.locked&&wallet.seed.some(Boolean),'Unlock the wallet to sync records.')
  check(wallet.authority===a,'The wallet policy changed during sync. Try again.')
}
function newer(a:Authority,b:Authority){
  if(b.bundle.events.length>a.bundle.events.length||
    b.bundle.events.length===a.bundle.events.length&&b.events.length>a.events.length){
    verifyAuthority(b,a)
    return b
  }
  verifyAuthority(a,b)
  return a
}

// The server renders latest versions, so seq gaps are legal but duplicate IDs
// are not. Reject concurrent mutations and re-evaluate on the next sync.
async function inventory(node:Endpoint,remote:boolean,cursor=0):Promise<Inventory>{
  const records:Index=new Map(),unverified=new Set<string>()
  let head:number|undefined
  for(;;){
    const page=await node.list(cursor)
    head??=page.head
    check(page.head===head&&page.cursor>=cursor&&page.cursor<=head&&
      (!page.more||page.cursor>cursor)&&page.more===(page.cursor<head),'Storage changed during sync. Try again.')
    for(const row of page.unverified??[])unverified.add(row.id)
    for(const row of [...page.items,...(page.unverified??[])].sort((a,b)=>a.seq-b.seq)){
      if(!remote)await verifyReceipt(row,node.scope)
      check(row.seq>cursor&&!records.has(row.id),'Repeated storage receipt.')
      records.set(row.id,row)
      cursor=row.seq
    }
    check(page.cursor===cursor,'Incomplete storage inventory.')
    if(!page.more)return {records,unverified,head}
  }
}

// Cap live ciphertext in memory independently of the number and size of files.
function* groups(rows:Row[],deleting=false){
  for(let cursor=0;cursor<rows.length;){
    let end=cursor,size=0
    while(end<rows.length&&end-cursor<256&&(deleting||size+rows[end].bytes<=4*1024*1024))
      size+=rows[end++].bytes
    check(end>cursor,'Oversized replica record.')
    yield {cursor,items:rows.slice(cursor,end)}
    cursor=end
  }
}
async function download(source:Endpoint,rows:Row[]){
  const {items}=await source.read(rows.map(row=>row.id))
  check(items.length===rows.length,'Incomplete replica download.')
  return items.map((item,i)=>{
    const row=rows[i]
    // invoke and local.read authenticate the returned receipts. Bind each
    // download to the exact version in the inventory, not a later revision.
    check(!item.deleted&&row.id===item.id&&item.receipt.signature===row.receipt.signature&&
      recordID(item.ciphertext)===row.id&&storedBytes(item.ciphertext)===row.bytes,
      'The downloaded ciphertext does not match the signed inventory.')
    return item.ciphertext
  })
}

async function transfer(source:Endpoint,target:Endpoint,rows:Row[],mode:'write'|'delete',head:number){
  if(!rows.length)return
  const transfer=encode(crypto.getRandomValues(new Uint8Array(32)))
  const parts=Array.from(groups(rows,mode==='delete'),g=>({...g,next:null as string|null}))
  let root:string|null=null,bytes=0
  for(let i=parts.length-1;i>=0;i--){
    const part=parts[i]
    part.next=root
    const pairs=part.items.map(row=>[row.id,mode==='write'?row.bytes:0])
    if(mode==='write')for(const row of part.items)bytes+=row.bytes
    root=hash(['zweb.drive.part/1',transfer,mode,part.cursor,pairs,part.next])
  }
  const command={transfer,mode,count:rows.length,bytes,root,provider:fingerprint(target.scope.publicKeyJwk)}
  async function send(action:'start'|'part',input:Record<string,unknown>,cursor:number){
    const ack=await target.send(action,input)
    const done=cursor===rows.length
    check('transfer' in ack&&ack.transfer===transfer&&ack.cursor===cursor&&ack.done===done&&
      ack.head===head+(done?cursor:0),'Replica changed or failed to confirm this transfer. Sync again.')
  }
  try{
    await send('start',command,0)
    for(const {cursor,items,next} of parts){
      const values=mode==='write'?await download(source,items):items.map(row=>row.id)
      await send('part',{transfer,cursor,next,[mode]:values},cursor+items.length)
    }
  }catch(error){
    // Committed operations remain durable even if the final reply was lost.
    // A later sync compares fresh signed inventories before resending anything.
    await target.send('cancel',{transfer}).catch(()=>{})
    throw error
  }
}

// A malicious DWN can sign receipts for arbitrary bytes. Accept only roots
// authenticated by this wallet's file key, and the exact IDs they commit to.
async function authenticate(wallet:Wallet,node:Node,incoming:Row[],snapshot:Inventory,local:Index){
  const {unverified,records}=snapshot
  const key=await crypto.subtle.importKey('raw',wallet.files,'AES-GCM',false,['decrypt'])
  const linked=new Set<string>(),held=new Set<string>(),files:HistoricalFile[]=[]
  const read=async(id:string)=>{
    const item=records.get(id)
    check(item&&!item.deleted,'Missing encrypted file record.')
    return (await download(node,[item]))[0]
  }
  for(const {items} of groups(incoming.filter(row=>row.prefix===manifestPrefix))){
    const ciphertexts=await download(node,items)
    for(const [i,row] of items.entries()){
      const root=await openManifest(key,wallet.did,row.id,ciphertexts[i],read)
      const ids=[row.id,...root.chunks,...(root.indexes??[])]
      for(const id of ids){
        const part=records.get(id)
        check(part&&!part.deleted&&!local.get(id)?.deleted,'Missing encrypted file record.')
        check(!linked.has(id),'Conflicting encrypted file selections.')
        linked.add(id)
      }
      if(ids.some(id=>unverified.has(id)&&!local.has(id))){
        // An uncertain writer cannot smuggle orphaned chunks into the drive.
        // Authenticate every byte before allowing a human to adopt this file.
        const sum=sha256.create()
        try{
          for await(const clear of openFileChunks(key,wallet.did,root,read)){
            try{sum.update(clear)}finally{clear.fill(0)}
          }
          files.push({name:root.path,size:root.size,ids,sha256:'sha256:'+bytesToHex(sum.digest())})
        }finally{sum.destroy()}
        for(const id of ids)held.add(id)
      }
    }
  }
  check(incoming.every(row=>linked.has(row.id)),'The replica contains records outside the authenticated file selection.')
  return {accepted:incoming.filter(row=>!held.has(row.id)),files}
}

const adapters={local,localScope,ingest,importDeleted,info,invoke,catchup,previous,remember,withdrawals,queueWithdrawal,clearWithdrawal}
type Adapters=typeof adapters

// A driver per wallet serializes explicit syncs and policy changes. Local
// mutations additionally share the UI's cross-tab drive lock.
export class Replication {
  private tail=Promise.resolve()
  private listeners=new Set<()=>void>()
  private status:Status=empty
  private review?:{a:Authority,head:number,view:Review,candidates:Candidate[]}
  private stop=new AbortController()
  private signal=this.stop.signal
  constructor(private wallet:Wallet,private io:Adapters=adapters){
    if(wallet.locked)return
    globalThis.window?.addEventListener?.('zweb-wallet-locked',()=>{
      if(!wallet.locked)return
      this.review=undefined
      this.stop.abort()
    },{signal:this.signal})
  }
  pendingImport(){
    if(!this.wallet.locked&&this.review?.a===this.wallet.authority)return structuredClone(this.review.view)
  }
  watch(fn:()=>void){this.listeners.add(fn);return ()=>{this.listeners.delete(fn)}}
  current(){
    const total=latest(this.wallet.authority).services.length
    return total===this.status.total?this.status:{...empty,total}
  }
  private report(verified:number,message:string,policyOnly=false,pending=true){
    this.status={verified,total:latest(this.wallet.authority).services.length,message,policyOnly,pending}
    for(const fn of this.listeners)fn()
    return message
  }
  private run(fn:()=>Promise<string>){
    const job=this.tail.then(fn)
    this.tail=job.then(()=>{},error=>{this.report(0,error instanceof Error?error.message:'Replica verification failed.')})
    return job
  }
  private device(a:Authority):Endpoint{
    const {wallet,io}=this
    return {
      scope:io.localScope(wallet),
      list:async after=>{active(wallet,a);return io.local(wallet,'list',{after,limit:100})},
      read:async ids=>{active(wallet,a);return io.local(wallet,'read',{ids})},
      send:async(action,input)=>{active(wallet,a);return io.ingest(wallet,action,input)}
    }
  }
  private remote(a:Authority,service:Service,scope:Scope):Node{
    const {wallet,io,signal}=this
    return {
      service,scope,
      list:async after=>{
        active(wallet,a)
        return io.invoke(service,a,wallet.seed,'list',{after,limit:32},{scope,signal,priorEpochs:wallet.priorEpochs})
      },
      read:async ids=>{active(wallet,a);return io.invoke(service,a,wallet.seed,'read',{ids},{scope,signal})},
      send:async(action,input)=>{active(wallet,a);return io.invoke(service,a,wallet.seed,action,input,{scope,signal})}
    }
  }
  private async reconcilePolicy(){
    const {wallet,io}=this
    for(let round=0;round<4;round++){
      const a=wallet.authority
      active(wallet,a)
      const {policy}=verifyAuthority(a)
      check(policy.did===wallet.did,'Wrong wallet DID.')
      const pending:string[]=[]
      const denied:Service[]=[]
      const replies=await Promise.allSettled(policy.services.map(async service=>{
        const scope=await io.info(service.origin,this.signal)
        active(wallet,a)
        if(fingerprint(scope.publicKeyJwk)!==service.pin)return undefined
        const {authority}=await io.invoke(service,a,wallet.seed,'policy',{},{scope,signal:this.signal})
        return {node:this.remote(a,service,scope),authority}
      }))
      active(wallet,a)
      let current=a
      const nodes:Node[]=[]
      for(const [i,reply] of replies.entries()){
        if(reply.status==='rejected'){
          const service=policy.services[i]
          if(reply.reason instanceof ProviderUnavailable||[404,410].includes(reply.reason?.status))
            pending.push(service.origin+' unavailable')
          else if(reply.reason?.status===403){
            denied.push(service)
            pending.push(service.origin+' denied access. Check authorization and capacity')
          }else throw reply.reason
          continue
        }
        if(!reply.value){
          denied.push(policy.services[i])
          pending.push(policy.services[i].origin+' signing key changed. No wallet data sent')
          continue
        }
        current=newer(current,reply.value.authority)
        nodes.push(reply.value.node)
      }
      if(a===current)return {a,nodes,pending,denied}
      await wallet.update(current)
    }
    throw Error('Providers are changing wallet policy during sync. Try again.')
  }
  private async retryWithdrawals(a:Authority,pending:string[]){
    const {wallet,io}=this
    const queue=await io.withdrawals(wallet.did,[a,...(wallet.priorEpochs??[])])
    for(const {service,authority} of queue){
      active(wallet,a)
      // Only disclose the original signed withdrawal. Later private policies,
      // even if known locally, are outside the retired provider's audience.
      if(contains(latest(a).services,service)){
        await io.clearWithdrawal(wallet.did,service,authority)
        continue
      }
      try{
        check(authority,'Missing original withdrawal.')
        verifyAuthority(a,authority)
        await io.invoke(service,authority,wallet.seed,'policy',{},{signal:this.signal})
        await io.clearWithdrawal(wallet.did,service,authority)
      }catch{
        active(wallet,a)
        pending.push(service.origin+' has not acknowledged removal')
      }
    }
  }
  private async snapshot(node:Node,trusted?:Inventory){
    // Resume only where every old ID already has a locally authenticated
    // version. Receipt metadata alone cannot authorize an import or deletion.
    // Incomplete copies, unresolved writes/deletes and replacements always
    // re-fetch full transfer proofs, including the writer's current rights.
    const prior=trusted&&await this.io.previous(this.wallet.did,node.service)
    const resume=prior&&prior.items.every(row=>{
      const local=trusted!.records.get(row.id)
      return local&&(!row.deleted||local.deleted)
    })
    if(resume){
      const scope={...node.scope,account:this.wallet.did}
      for(const row of prior.items)await verifyReceipt(row,scope)
    }
    const result=await inventory(node,true,resume?prior.head:0)
    if(resume){
      const kept=prior.items.filter(row=>!result.records.has(row.id))
      result.records=new Map([...kept.map(row=>[row.id,row] as const),...result.records])
    }
    await this.io.remember(this.wallet.did,node.service,{head:result.head,items:[...result.records.values()]})
    return result
  }
  private async pull(a:Authority,node:Node,result:Inventory){
    const {wallet,io}=this,device=this.device(a)
    const remote=[...result.records.values()]
    return withLocalMutation(wallet,async()=>{
      let here=await inventory(device,false)
      const deleted=remote.filter(row=>row.deleted&&!result.unverified.has(row.id)&&!here.records.get(row.id)?.deleted)
      for(const {items} of groups(deleted,true)){
        active(wallet,a)
        await io.importDeleted(wallet,items)
      }
      if(deleted.length)here=await inventory(device,false)
      const incoming=remote.filter(row=>!row.deleted&&!here.records.has(row.id))
      const {accepted,files}=await authenticate(wallet,node,incoming,result,here.records)
      await transfer(node,device,accepted,'write',here.head)
      return {node,snapshot:result,files}
    })
  }
  private async push(a:Authority,node:Node,result:Inventory,here:Inventory,readBack:boolean){
    const {wallet}=this,device=this.device(a)
    const rights=latest(a).devices.find(d=>d.key===deviceKey(wallet.seed))!.rights
    const all=[...here.records.values()]
    const toDelete=all.filter(row=>row.deleted&&result.records.get(row.id)?.deleted===false)
    const missing=all.filter(row=>!row.deleted&&!result.records.has(row.id))
    if(toDelete.length&&!rights.includes('delete')||missing.length&&!rights.includes('write'))
      return 'needs a device with permission to finish replication'
    await transfer(device,node,toDelete,'delete',result.head)
    await transfer(device,node,missing,'write',result.head+toDelete.length)
    const updated=toDelete.length||missing.length?await this.snapshot(node):result
    for(const row of all){
      const other=updated.records.get(row.id)
      if(!row.deleted&&other?.deleted&&updated.unverified.has(row.id))return 'has unresolved deletion evidence'
      check(row.deleted?!other||other.deleted:other&&!other.deleted&&other.bytes===row.bytes,
        'The provider did not confirm all committed records. Sync again.')
    }
    if(readBack){
      for(const {items} of groups([...updated.records.values()].filter(r=>!r.deleted)))await download(node,items)
    }
    for(const id of updated.unverified){
      if(updated.records.get(id)?.deleted){
        if(!here.records.get(id)?.deleted)return 'has unresolved deletion evidence'
      }else if(!here.records.has(id))return 'has historical files awaiting administrator review'
    }
  }
  private async copy(targets?:Service[]){
    const {wallet}=this
    this.review=undefined
    const {a,nodes,pending,denied}=await this.reconcilePolicy()
    const ready=new Map<Node,Inventory>()
    const candidates:Candidate[]=[]
    const verified:Service[]=[]
    const failures:unknown[]=[]
    const trusted=!targets&&nodes.length?await inventory(this.device(a),false):undefined
    for(const node of nodes){
      try{
        const data=await this.snapshot(node,trusted)
        candidates.push(await this.pull(a,node,data))
        ready.set(node,data)
      }catch(error){
        active(wallet,a)
        if(error instanceof ProviderUnavailable)pending.push(node.service.origin+' unavailable')
        else failures.push(error)
      }
    }
    // Pull before any outbound transfer, so a valid deletion on one replica
    // wins over a stale live record on any other. Fan out only from local data.
    if(ready.size){
      const here=await inventory(this.device(a),false)
      this.prepareReview(a,here,candidates)
      for(const [node,result] of ready){
        try{
          const problem=await this.push(a,node,result,here,!!targets&&contains(targets,node.service))
          if(problem)pending.push(node.service.origin+' '+problem)
          else verified.push(node.service)
        }catch(error){
          active(wallet,a)
          if(error instanceof ProviderUnavailable)pending.push(node.service.origin+' unavailable')
          else if(error instanceof Error&&'status' in error&&(error.status===402||error.status===413))
            pending.push(node.service.origin+' needs additional storage capacity')
          else failures.push(error)
        }
      }
      if(targets){
        const now=await this.device(a).list(here.head)
        check(now.head===here.head,'Local records changed during verification. Sync again.')
      }
    }
    if(failures.length)throw failures[0]
    active(wallet,a)
    return {a,verified,pending,denied}
  }
  private async finish(a:Authority,count:number,pending:string[],policyOnly=false){
    const {wallet}=this
    await this.retryWithdrawals(a,pending)
    active(wallet,a)
    const amount=count+' provider'+(count===1?'':'s')+'.'
    const message=!latest(a).services.length?'Saved on this device.':
      (policyOnly?'Policy verified at ':'Verified ')+amount
    return this.report(count,pending.length?'Pending: '+pending.join(', ')+'. '+message:message,policyOnly,!!pending.length)
  }
  private prepareReview(a:Authority,here:Inventory,offered:Candidate[]){
    const selected=new Set<string>(),candidates:Candidate[]=[]
    for(const candidate of offered){
      const files=candidate.files.filter(({ids})=>{
        // Another current writer may already have supplied a trusted version.
        if(here.records.has(ids[0])||selected.has(ids[0]))return false
        if(ids.some(id=>here.records.get(id)?.deleted))return false
        selected.add(ids[0])
        return true
      })
      if(files.length)candidates.push({...candidate,files})
    }
    if(!candidates.length)return
    const providers=candidates.map(c=>c.node.service.origin)
    const files=candidates.flatMap(c=>c.files.map(({name,size,sha256})=>({name,size,sha256})))
    const evidence=candidates.map(({node,snapshot,files})=>[
      node.service,snapshot.head,files.map(({name,size,sha256,ids})=>[name,size,sha256,ids.map(id=>
        hash([id,snapshot.records.get(id)!.receipt.signature]))])
    ])
    const digest=hash(['zweb.drive.historical-import/1',this.wallet.did,hash(a.events.at(-1)),here.head,evidence])
    this.review={a,head:here.head,view:{digest,providers,files},candidates}
  }
  approveImport(digest:string){
    const {wallet}=this
    return this.run(async()=>{
      const reviewed=this.review
      const changed='Historical file selection changed. Sync and review the files again.'
      check(reviewed&&digest===reviewed.view.digest,changed)
      active(wallet,reviewed.a)
      check(latest(reviewed.a).devices.some(d=>d.key===deviceKey(wallet.seed)&&d.rights.includes('admin')),
        'Only an administrator can approve a historical file import.')
      await wallet.confirm('Adopt '+reviewed.view.files.length+' historical files for '+wallet.did+' '+digest)
      active(wallet,reviewed.a)
      // Re-list and re-authenticate after consent. Changed sources, approved
      // IDs, receipts, roster or local state invalidate the one-use approval.
      await this.copy()
      const fresh=this.review
      this.review=undefined
      check(fresh&&fresh.view.digest===digest,changed)
      await withLocalMutation(wallet,async()=>{
        const device=this.device(fresh.a)
        const here=await inventory(device,false)
        check(here.head===fresh.head,changed)
        let cursor=fresh.head
        for(const {node,snapshot,files} of fresh.candidates){
          const wanted=new Set(files.flatMap(file=>file.ids))
          const records=[...snapshot.records.values()].filter(row=>wanted.has(row.id)&&!here.records.has(row.id))
          await transfer(node,device,records,'write',cursor)
          cursor+=records.length
        }
      })
      const {a,verified,pending}=await this.copy()
      return this.finish(a,verified.length,pending)
    })
  }
  syncPolicy(){
    return this.run(async()=>{
      const {a,nodes,pending}=await this.reconcilePolicy()
      return this.finish(a,nodes.length,pending,true)
    })
  }
  sync(){
    return this.run(async()=>{
      const {a,verified,pending}=await this.copy()
      return this.finish(a,verified.length,pending)
    })
  }
  acquire(candidate:Service){
    const {wallet,io}=this
    const service=structuredClone(candidate),initial=wallet.authority
    return this.run(async()=>{
      active(wallet,initial)
      validateServices([service])
      check(!contains(latest(initial).services,service),'These settings are already in use.')
      const scope=await io.info(service.origin,this.signal)
      check(fingerprint(scope.publicKeyJwk)===service.pin,'Unexpected signing key for this provider.')
      active(wallet,initial)
      await wallet.confirm('Request signed settings for '+wallet.did+' from '+service.origin+' '+service.pin)
      active(wallet,initial)
      const next=await io.catchup(service,initial,wallet.seed,{scope,signal:this.signal})
      active(wallet,initial)
      const {policy}=verifyAuthority(next,initial)
      check(contains(policy.services,service)&&policy.devices.some(d=>d.key===deviceKey(wallet.seed)),
        'The signed settings do not authorize this provider and device.')
      await wallet.update(next)
      const {a,verified,pending}=await this.copy()
      return this.finish(a,verified.length,pending)
    })
  }
  configure(proposed:Service[]){
    const {wallet,io}=this
    const services=structuredClone(proposed),initial=wallet.authority
    return this.run(async()=>{
      active(wallet,initial)
      validateServices(services)
      const {policy}=verifyAuthority(initial)
      check(policy.devices.find(d=>d.key===deviceKey(wallet.seed))?.rights.includes('admin'),
        'An administrator must authorize storage changes.')
      const added=services.filter(s=>!contains(policy.services,s))
      const removed=policy.services.filter(s=>!contains(services,s))
      const overlap=[...policy.services,...added]
      validateServices(overlap)
      check(initial.events.length+Number(!!added.length)+Number(!!removed.length)<=64,
        'Rotate the controller before changing providers.')
      // Authenticate the proposed destination before disclosing even the DID.
      for(const service of added){
        const scope=await io.info(service.origin,this.signal)
        check(fingerprint(scope.publicKeyJwk)===service.pin,'The new provider does not match the approved signing key.')
      }
      const before=await this.reconcilePolicy()
      active(wallet,initial)
      if(!added.length&&!removed.length){
        const {a,verified,pending}=await this.copy()
        return this.finish(a,verified.length,pending)
      }
      const unavailable=removed.filter(s=>!contains(before.nodes.map(n=>n.service),s))
      check(services.length||unavailable.every(s=>contains(before.denied,s)),
        'Reconnect the last provider before switching to local storage.')
      // Consent covers the transition, including the short overlap needed to
      // copy data while retaining the old provider as a verified source.
      const staged=added.length?advance(initial,wallet.seed,{services:removed.length?overlap:services}):initial
      const final=removed.length?advance(staged,wallet.seed,{services}):staged
      await wallet.confirm('Change storage providers for '+wallet.did+' to '+
        (services.map(s=>s.origin+' '+s.pin).join(', ')||'this device only')+
        (unavailable.length?'. Unreachable providers may have unseen records.':''))
      active(wallet,initial)
      if(added.length)await wallet.update(staged)
      const stage=wallet.authority
      const copied=await this.copy(removed.length?services:undefined)
      active(wallet,stage)
      if(!removed.length)return this.finish(stage,copied.verified.length,copied.pending)
      check(services.every(s=>contains(copied.verified,s)),
        'Replacement incomplete. Reconnect and verify the new providers before removing the old ones.')
      // Refuse to lose any known data, even when the old node is unreachable.
      const device=this.device(stage),here=await inventory(device,false)
      for(const service of removed){
        const known=await io.previous(wallet.did,service)
        if(!services.length)check(contains(copied.verified,service)||(!known&&contains(copied.denied,service)),
          'Reconnect and verify the last provider first.')
        for(const row of known?.items??[]){
          const local=here.records.get(row.id)
          check(local&&(!row.deleted||local.deleted),'Resolve missing or conflicting records before removal.')
        }
      }
      if(!services.length)for(const {items} of groups([...here.records.values()].filter(r=>!r.deleted)))
        await download(device,items)
      for(const service of removed)await io.queueWithdrawal(wallet.did,service,final)
      active(wallet,stage)
      await wallet.update(final)
      const {a,verified,pending}=await this.copy()
      return this.finish(a,verified.length,pending)
    })
  }
}

const drivers=new WeakMap<Wallet,Replication>()
function driver(wallet:Wallet){
  let instance=drivers.get(wallet)
  if(!instance){instance=new Replication(wallet);drivers.set(wallet,instance)}
  return instance
}
export const sync=(wallet:Wallet)=>driver(wallet).sync()
export const syncPolicy=(wallet:Wallet)=>driver(wallet).syncPolicy()
export const acquire=(wallet:Wallet,service:Service)=>driver(wallet).acquire(service)
export const pendingImport=(wallet:Wallet)=>driver(wallet).pendingImport()
export const approveImport=(wallet:Wallet,digest:string)=>driver(wallet).approveImport(digest)
export const configure=(wallet:Wallet,services:Service[])=>driver(wallet).configure(services)
export const replicaStatus=(wallet:Wallet)=>driver(wallet).current()
export const watchReplicas=(wallet:Wallet,listener:()=>void)=>driver(wallet).watch(listener)
