// Portable DWN client. The caller chooses an authorized destination and retains
// its policy high-water mark. A discovery result by itself never permits I/O.
import {fingerprint,recordID,verifyReceipt,type RecordItem,type Scope} from '../dwn/index.ts'
import {hash} from '../kernel/index.ts'
import {post} from './wire.ts'
import {decode,deviceKey,encode,sign,validateServices,verify,verifyAuthority,type Authority,type Service} from './authority.ts'
export {ProviderUnavailable} from './wire.ts'

type Body=Record<string,unknown>
export type Action='policy'|'list'|'read'|'start'|'part'|'cancel'
type Listed=RecordItem & {prefix?:string,transfer?:string}
export type Page={
  items:Listed[],unverified?:Listed[],head:number,cursor:number,more:boolean,
  publicKeyJwk:Scope['publicKeyJwk'],storageMode:'hosted'|'self-hosted',quotaBytes:number|null,usedBytes:number
}
type Download=RecordItem & {ciphertext:string}
type Ack={transfer:string,cursor:number,done:boolean,head:number}
type Replies={
  policy:{authority:Authority},list:Page,read:Download|{items:Download[]},
  start:Ack,part:Ack,cancel:{cancelled:true}
}
type Options={previous?:Authority,priorEpochs?:Authority[],signal?:AbortSignal,scope?:Scope}
function check(value:unknown,message='Invalid DWN reply.'):asserts value {
  if(!value)throw Error(message)
}
const object=(v:unknown):v is Body=>v!==null&&typeof v==='object'&&!Array.isArray(v)
const natural=(n:unknown):n is number=>typeof n==='number'&&Number.isSafeInteger(n)&&n>=0
const digest=(v:unknown):v is string=>typeof v==='string'&&/^sha256:[a-f0-9]{64}$/.test(v)
function fields(value:unknown,names:string[]):asserts value is Body {
  check(object(value)&&Object.keys(value).length===names.length&&names.every(k=>Object.hasOwn(value,k)))
}
function recordFields(value:unknown,download:boolean):asserts value is RecordItem & Body {
  check(object(value))
  const hint=value.deleted?[]:['prefix']
  fields(value,['id','seq','bytes','createdAt','deleted','receipt',...hint,download?'ciphertext':'transfer'])
  fields(value.receipt,['body','publicKeyJwk','signature'])
  if(!value.deleted){
    check(typeof value.prefix==='string')
    decode(value.prefix,8)
  }
}

// A scope from info() can be reused briefly within a sync. Never infer trust
// from an arbitrary scope object passed by a caller or from an unpinned key.
const observed=new WeakMap<Scope,{origin:string,pin:string,until:number}>()
export async function info(origin:string,signal?:AbortSignal):Promise<Scope>{
  const data=await post(origin,'info',{},signal)
  check(data.origin===origin&&object(data.publicKeyJwk)&&Object.keys(data).length===2,'Unexpected DWN identity.')
  const scope:Scope={origin,account:'',publicKeyJwk:data.publicKeyJwk as Scope['publicKeyJwk']}
  observed.set(scope,{origin,pin:fingerprint(scope.publicKeyJwk),until:performance.now()+30000})
  return scope
}

async function checkedScope(origin:string,pin:string,account:string,options:Options):Promise<Scope>{
  const current=options.scope
  const seen=current&&observed.get(current)
  const scope=current&&seen&&seen.until>performance.now()&&seen.origin===origin&&seen.pin===pin?
    current:await info(origin,options.signal)
  check(scope.origin===origin&&fingerprint(scope.publicKeyJwk)===pin,'DWN signing key differs from its authorized pin.')
  if(scope!==current&&current&&seen&&seen.origin===origin&&seen.pin===pin){
    observed.set(current,observed.get(scope)!)
  }
  return {origin,account,publicKeyJwk:{...scope.publicKeyJwk}}
}

// The device authenticates the ciphertext through its content address. This
// lets another replica verify a page without disclosing whole file contents.
function requestDigest(action:Action,body:Body){
  if(action!=='part'||!Array.isArray(body.write))return hash(body)
  const write=body.write.map((ciphertext:string)=>[recordID(ciphertext),Math.floor(ciphertext.length*3/4)])
  return hash({transfer:body.transfer,cursor:body.cursor,next:body.next,write})
}

function requestProof(proof:unknown,body:Body,action:'start'|'part',scope:Scope,pin:string) {
  fields(proof,['profile','did','head','policyHash','device','origin','pin','action','at','nonce','signature'])
  const {profile,did,head,policyHash,device,origin,at,nonce,signature}=proof
  check(profile==='zweb.dwn.request/1'&&did===scope.account&&origin===scope.origin&&proof.pin===pin&&
    proof.action===action&&typeof head==='string'&&typeof device==='string'&&digest(policyHash)&&
    natural(at)&&typeof nonce==='string'&&typeof signature==='string')
  decode(nonce,32)
  check(verify(device,[profile,did,head,policyHash,device,origin,pin,action,at,nonce,hash(body)],signature),
    'Invalid signed transfer request.')
  return {head,policyHash,device}
}

type Selection={mode:'delete'|'write',records:Map<string,number>}

// A provider receipt by itself cannot authorize either writing or deleting
// an independent copy. Match every visible row to signed device evidence.
function authorizedTransfers(deletions:Body,writes:Body,rows:Map<string,Selection>,scope:Scope,
  history:Authority,priorEpochs:Authority[]) {
  check(Object.keys(deletions).length+Object.keys(writes).length===rows.size,'Missing signed transfer evidence.')
  const unresolved=new Set<string>()
  if(!rows.size)return unresolved
  const pin=fingerprint(scope.publicKeyJwk)
  const current=history.events.at(-1)!.body
  const policies=new Map(history.events.map(event=>[hash(event),event.body]))
  const earlier=new Set<string>(history.bundle.events.slice(0,-1).map(({raw})=>JSON.parse(raw).d))
  const checked=new Set<string>()
  for(const [transfer,{mode,records}] of rows){
    decode(transfer,32)
    const entry=(mode==='delete'?deletions:writes)[transfer]
    fields(entry,['command','proof','parts'])
    const {command,proof,parts}=entry
    fields(command,['transfer','mode','count','bytes','root','provider'])
    const {count,root}=command
    check(command.transfer===transfer&&command.mode===mode&&command.provider===pin&&digest(root)&&
      natural(count)&&count>=records.size&&natural(command.bytes)&&
      (mode==='delete'?command.bytes===0:command.bytes>=48*count&&command.bytes<=524288*count)&&
      Array.isArray(parts)&&parts.length>0&&parts.length<=records.size+1)
    const start=requestProof(proof,command,'start',scope,pin)
    // A controller rotation is not a commitment to the previous device log.
    // Only a locally pinned prior epoch can authorize actions under that head.
    if(earlier.has(start.head)&&!checked.has(start.head)){
      checked.add(start.head)
      const prior=priorEpochs.find(a=>a.events.at(-1)?.body.head===start.head)
      if(prior){
        verifyAuthority(history,prior)
        for(const event of prior.events)policies.set(hash(event),event.body)
      }
    }
    const policy=policies.get(start.policyHash)
    if(!policy&&earlier.has(start.head))unresolved.add(transfer)
    else check(policy?.head===start.head&&policy.devices.some(d=>d.key===start.device&&d.rights.includes(mode))&&
      policy.services.some(s=>s.origin===scope.origin&&s.pin===pin),'Unauthorized transfer request.')
    // A revoked key and a dishonest provider could backdate a new operation.
    if(!current.devices.some(d=>d.key===start.device&&d.rights.includes(mode)))unresolved.add(transfer)
    const covered=new Map<string,number>()
    let end=-1,previousNext:unknown,bytes=0
    for(const part of parts){
      fields(part,['body','proof'])
      fields(part.body,['transfer','cursor',mode,'next'])
      const {cursor,next}=part.body,values=part.body[mode]
      check(part.body.transfer===transfer&&natural(cursor)&&cursor>=end&&Array.isArray(values)&&
        values.length>0&&values.length<=256&&cursor+values.length<=count&&
        (cursor+values.length===count?next===null:digest(next)))
      const pairs=values.map((value:unknown)=>{
        const pair=mode==='write'?value:[value,0]
        check(Array.isArray(pair)&&pair.length===2)
        const [id,size]=pair
        check(digest(id)&&!covered.has(id)&&natural(size)&&(mode==='write'?size>=48&&size<=524288:size===0))
        covered.set(id,size)
        bytes+=size
        return [id,size] as const
      })
      check(bytes<=command.bytes&&(next===null||pairs.some(([id])=>records.has(id))))
      const signed=requestProof(part.proof,part.body,'part',scope,pin)
      check(signed.device===start.device&&signed.policyHash===start.policyHash&&signed.head===start.head)
      // A page may cover only the middle of a transfer. Check all visible
      // commitment links in addition to the signature on every part.
      const commitment=hash(['zweb.drive.part/1',transfer,mode,cursor,pairs,next])
      if(cursor===0)check(commitment===root)
      if(cursor===end)check(commitment===previousNext)
      previousNext=next
      end=cursor+values.length
    }
    // An interrupted transfer may have sent earlier parts before cancellation.
    check(end===count&&previousNext===null,'Missing final signed transfer part.')
    if(covered.size===count)check(bytes===command.bytes)
    for(const [id,size] of records)check(covered.get(id)===size,'Missing device approval for this record.')
  }
  return unresolved
}

async function page(data:Body,body:Body,scope:Scope,history:Authority,priorEpochs:Authority[]):Promise<Page>{
  fields(data,['items','head','cursor','more','publicKeyJwk','storageMode','usedBytes','quotaBytes','deletions','writes'])
  const {items,head,cursor,more,publicKeyJwk,storageMode,usedBytes,quotaBytes}=data
  const limit=body.limit??100
  const after=body.after??0
  check(Array.isArray(items)&&natural(limit)&&items.length<=limit&&limit>0&&limit<=100&&
    natural(after)&&natural(head)&&natural(cursor)&&cursor<=head&&more===(cursor<head)&&
    natural(usedBytes)&&((storageMode==='hosted'&&natural(quotaBytes))||
      (storageMode==='self-hosted'&&quotaBytes===null))&&
    object(publicKeyJwk)&&fingerprint(publicKeyJwk as Scope['publicKeyJwk'])===fingerprint(scope.publicKeyJwk))
  let seq=after
  const seen=new Set<string>(),rows=new Map<string,Selection>()
  for(const item of items){
    recordFields(item,false)
    await verifyReceipt(item,scope)
    check(!seen.has(item.id)&&item.seq>seq)
    check(typeof item.transfer==='string'&&item.bytes>=48)
    const mode=item.deleted?'delete':'write'
    const group=rows.get(item.transfer)??{mode,records:new Map<string,number>()}
    check(group.mode===mode)
    group.records.set(item.id,item.deleted?0:item.bytes)
    rows.set(item.transfer,group)
    seen.add(item.id)
    seq=item.seq
  }
  check(cursor===seq&&(!more||items.length>0))
  const {deletions,writes}=data
  check(object(deletions)&&object(writes))
  const unresolved=authorizedTransfers(deletions,writes,rows,scope,history,priorEpochs)
  const pending=(row:{transfer:string})=>unresolved.has(row.transfer)
  return {head,cursor,more,storageMode,usedBytes,quotaBytes,publicKeyJwk:scope.publicKeyJwk,
    items:items.filter(row=>!pending(row)),unverified:items.filter(pending)}
}

async function contents(data:Body,body:Body,scope:Scope){
  if(Array.isArray(body.ids))fields(data,['items'])
  const ids=Array.isArray(body.ids)?body.ids:[body.id]
  const items=Array.isArray(body.ids)?data.items:[data]
  check(Array.isArray(items)&&items.length===ids.length&&items.length>0&&items.length<=256)
  for(const [i,item] of items.entries()){
    recordFields(item,true)
    await verifyReceipt(item,scope)
    check(!item.deleted&&item.id===ids[i]&&item.bytes>=48&&typeof item.ciphertext==='string'&&
      item.bytes===Math.floor(item.ciphertext.length*3/4)&&recordID(item.ciphertext)===item.id&&
      item.prefix===encode(decode(item.ciphertext.slice(0,12),9).subarray(0,8)),
      'DWN ciphertext does not match the requested signed record.')
  }
}

function parameters(action:Action,body:Body,pin:string) {
  if(action==='policy')return fields(body,[])
  if(action==='list'){
    check(Object.keys(body).every(k=>k==='after'||k==='limit')&&
      (!Object.hasOwn(body,'after')||natural(body.after))&&
      (!Object.hasOwn(body,'limit')||natural(body.limit)&&body.limit>0&&body.limit<=100))
    return
  }
  if(action==='read'){
    if(Array.isArray(body.ids)){
      fields(body,['ids'])
      check(body.ids.length>0&&body.ids.length<=256&&body.ids.every(digest)&&new Set(body.ids).size===body.ids.length)
    }else{
      fields(body,['id'])
      check(digest(body.id))
    }
    return
  }
  check(typeof body.transfer==='string')
  decode(body.transfer,32)
  if(action==='cancel')return fields(body,['transfer'])
  if(action==='start'){
    fields(body,['transfer','mode','count','root','bytes','provider'])
    check(body.provider===pin,'Unexpected transfer provider.')
    check(digest(body.root)&&natural(body.count)&&body.count>0&&natural(body.bytes)&&
      (body.mode==='delete'?body.bytes===0:body.mode==='write'&&body.bytes>=48*body.count&&body.bytes<=524288*body.count))
    return
  }
  const mode=Object.hasOwn(body,'delete')?'delete':'write'
  fields(body,['transfer','cursor','next',mode])
  const entries=body[mode]
  check(natural(body.cursor)&&(body.next===null||digest(body.next))&&Array.isArray(entries)&&
    entries.length>0&&entries.length<=256&&entries.every(item=>mode==='delete'?digest(item):
      typeof item==='string'&&item.length>=64&&item.length<=699051&&/^[A-Za-z0-9_-]+$/.test(item)))
}

export function invoke(service:Service,authority:Authority,seed:Uint8Array,action:'read',input:{id:string},options?:Options):Promise<Download>
export function invoke(service:Service,authority:Authority,seed:Uint8Array,action:'read',input:{ids:string[]},options?:Options):Promise<{items:Download[]}>
export function invoke<A extends Action>(service:Service,authority:Authority,seed:Uint8Array,action:A,input:Body,options?:Options):Promise<Replies[A]>
export function invoke(service:Service,authority:Authority,seed:Uint8Array,action:Action,input:Body,options:Options={}):Promise<Replies[Action]>{
  return perform(service,authority,seed,action,input,options,false)
}

// Explicit recovery only. The user must independently confirm this exact
// destination before revealing a local-only ancestor. A service selected by
// discovery alone must never receive even a policy request.
export async function catchup(service:Service,authority:Authority,seed:Uint8Array,
  options:Pick<Options,'scope'|'signal'>={}):Promise<Authority>{
  try{
    const reply=await perform(service,authority,seed,'policy',{},options,true)
    check('authority' in reply)
    return reply.authority
  }catch(error){
    if(error instanceof Error&&'status' in error){
      if(error.status===403)throw Object.assign(Error('This provider has no matching signed settings for this device.'),{status:403})
      if(error.status===409)throw Object.assign(Error('This provider has conflicting signed settings.'),{status:409})
    }
    throw error
  }
}

async function perform(service:Service,authority:Authority,seed:Uint8Array,action:Action,input:Body,
  options:Options,explicitCatchup:boolean):Promise<Replies[Action]>{
  options.signal?.throwIfAborted()
  check(['policy','list','read','start','part','cancel'].includes(action)&&object(input),'Invalid DWN action.')
  const {origin,pin}=service
  validateServices([{origin,pin}])
  const history=structuredClone(authority)
  const {policy,digest}=verifyAuthority(history,options.previous)
  const {did,head,devices,services}=policy
  const device=deviceKey(seed)
  const member=devices.find(d=>d.key===device)
  check(member,'This device is not authorized by the wallet.')
  const matches=(s:Service)=>s.origin===origin&&s.pin===pin
  // A final policy update can retire a provider. It may not send any records.
  const prior=history.events.at(-2)??(options.previous&&options.previous.bundle.events.length+1===history.bundle.events.length?
    options.previous.events.at(-1):undefined)
  check(services.some(matches)||action==='policy'&&(explicitCatchup||prior?.body.services.some(matches)),
    'This provider is outside the wallet policy.')
  const body=structuredClone(input)
  parameters(action,body,pin)
  if(action==='list'||action==='read')check(member.rights.includes('read'),'Read permission required.')
  if(action==='cancel')check(member.rights.includes('write')||member.rights.includes('delete'),'Transfer permission required.')
  if(action==='start'||action==='part'){
    const mode=action==='start'?body.mode:Object.hasOwn(body,'delete')?'delete':'write'
    check((mode==='write'||mode==='delete')&&member.rights.includes(mode),'Transfer permission required.')
  }
  const scope=await checkedScope(origin,pin,did,options)
  options.signal?.throwIfAborted()
  check(deviceKey(seed)===device,'The wallet is locked or the signer changed.')
  const at=Date.now(),nonce=encode(crypto.getRandomValues(new Uint8Array(32)))
  const signature=sign(seed,['zweb.dwn.request/1',did,head,digest,device,origin,pin,action,at,nonce,requestDigest(action,body)])
  const data=await post(origin,action,{authority:history,device,at,nonce,signature,body},options.signal)
  switch(action){
    case 'policy':{
      fields(data,['authority'])
      const current=verifyAuthority(data.authority,history).policy
      if(explicitCatchup)check(current.services.some(matches)&&current.devices.some(d=>d.key===device),
        'The returned policy does not authorize this provider and device.')
      break
    }
    case 'list':return page(data,body,scope,history,options.priorEpochs??[])
    case 'read':await contents(data,body,scope);break
    case 'cancel':fields(data,['cancelled']);check(data.cancelled===true);break
    case 'start':case 'part':
      fields(data,['transfer','cursor','done','head'])
      check(data.transfer===body.transfer&&natural(data.cursor)&&natural(data.head)&&typeof data.done==='boolean')
      if(action==='start')check(natural(body.count)&&data.cursor<=body.count&&data.done===(data.cursor===body.count))
      else {
        const entries=body.delete??body.write
        check(natural(body.cursor)&&Array.isArray(entries)&&data.cursor===body.cursor+entries.length&&data.done===(body.next===null))
      }
      break
  }
  return data as Replies[Action]
}
