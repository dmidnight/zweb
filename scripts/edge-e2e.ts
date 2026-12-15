// An independent wire client. Share only the solo DID and ML-DSA primitives,
// never wallet code, provider adapters, account APIs, cookies or server state.
import assert from 'node:assert/strict'
import {createHash,randomBytes} from 'node:crypto'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {create,rotate,verify as resolve,type Bundle} from '../packages/identity/index.ts'
import {pub,sign,verify} from '../packages/pq/index.ts'
import {launchLocal,type LocalService} from './local.ts'

type Service={origin:string,pin:string}
type Provider=Service&{key:Uint8Array}
type Device={key:string,rights:string[]}
type Event={body:{profile:'zweb.wallet.policy/1',did:string,head:string,seq:number,previous:string|null,
  signer:string,devices:Device[],services:Service[],visibility:'private'},signature:string}
type Authority={bundle:Bundle,events:Event[]}
type Action='policy'|'list'|'read'|'start'|'part'|'cancel'|'lease/status'
type Body=Record<string,unknown>
type RecordItem={id:string,bytes:number,seq:number,createdAt:string,deleted:boolean,ciphertext?:string,transfer?:string,
  receipt:{body:Body,publicKeyJwk:Body,signature:string}}
type Proof={at:number,nonce:string,signature:string}
type Evidence={command:Body,proof:Proof,parts:{body:Body,proof:Proof}[]}
type Snapshot={head:number,usedBytes:number,quotaBytes:number|null,items:RecordItem[],
  writes:Record<string,Evidence>,deletions:Record<string,Evidence>}

const canonical=(value:unknown)=>Buffer.from(JSON.stringify(value,(_,v)=>
  v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v))
const digest=(raw:Uint8Array)=>'sha256:'+createHash('sha256').update(raw).digest('hex')
const hash=(value:unknown)=>digest(canonical(value))
const encode=(v:Uint8Array)=>Buffer.from(v).toString('base64url')
const decode=(s:string)=>Buffer.from(s,'base64url')
const key=(seed:Uint8Array)=>encode(pub(seed))
const seed=()=>randomBytes(32)
const admin=(secret:Uint8Array)=>({key:key(secret),rights:['read','write','delete','admin']})
const id=(ciphertext:string)=>digest(decode(ciphertext))
const pair=(ciphertext:string)=>[id(ciphertext),decode(ciphertext).length] as const
const compact=(part:Body)=>Array.isArray(part.write)?{...part,write:part.write.map(pair)}:part
const signature=(secret:Uint8Array,v:unknown)=>encode(sign(secret,canonical(v)))

function policy(parent:Bundle|Authority,signer:Uint8Array,devices:Device[],providers:Provider[]):Authority {
  const {bundle,events}='bundle' in parent?parent:{bundle:parent,events:[]}
  const {did,head}=resolve(bundle)
  const services=providers.map(({origin,pin})=>({origin,pin}))
  const body:Event['body']={profile:'zweb.wallet.policy/1',did,head,seq:events.length,previous:events.length?hash(events.at(-1)):null,
    signer:key(signer),devices,services,visibility:'private'}
  return {bundle,events:[...events,{body,signature:signature(signer,body)}]}
}

function envelope(provider:Service,authority:Authority,secret:Uint8Array,action:Action,body:Body={},at=Date.now()){
  const nonce=encode(seed()),device=key(secret)
  const last=authority.events.at(-1)!
  const message=['zweb.dwn.request/1',authority.bundle.did,last.body.head,hash(last),device,
    provider.origin,provider.pin,action,at,nonce,hash(action==='part'?compact(body):body)]
  return {authority,device,at,nonce,body,signature:signature(secret,message)}
}
async function post<T=unknown>(origin:string,action:string,data:Body,status=200,headers:Record<string,string>={}):Promise<T>{
  const response=await fetch(origin+'/api/edge/'+action,{
    method:'POST',credentials:'omit',redirect:'error',headers:{'Content-Type':'application/json',...headers},
    body:JSON.stringify(data),signal:AbortSignal.timeout(30000)
  })
  assert.equal(response.headers.get('set-cookie'),null)
  assert.equal(response.headers.get('access-control-allow-credentials'),null)
  if(headers.Origin && status===200)assert.equal(response.headers.get('access-control-allow-origin'),headers.Origin)
  const result=await response.json()
  assert.equal(response.status,status,action+' returned '+response.status+', expected '+status+' '+(result.error??''))
  if(status!==200)assert.deepEqual(Object.keys(result),['error'])
  return result
}

// A different replica can authenticate every record using signed commitments
// even before fetching the ciphertext. Check the device and the provider.
function evidence(node:Provider,authority:Authority,device:string,job:ReturnType<typeof plan>,snapshot:Snapshot){
  const last=authority.events.at(-1)!
  const {did,head}=last.body,policyHash=hash(last)
  const check=(action:'start'|'part',body:Body,{at,nonce,signature,...fields}:Proof)=>{
    const profile='zweb.dwn.request/1', {origin,pin}=node
    assert.deepEqual(fields,{profile,did,head,policyHash,device,origin,pin,action})
    const transcript=[profile,did,head,policyHash,device,origin,pin,action,at,nonce,hash(body)]
    assert.ok(verify(decode(device),canonical(transcript),decode(signature)))
  }
  const selection=job.command.mode==='write'?snapshot.writes:snapshot.deletions
  assert.deepEqual(Object.keys(selection),[job.transfer])
  const {command,proof,parts}=selection[job.transfer]
  assert.deepEqual(command,job.command)
  check('start',command,proof)
  assert.deepEqual(parts.map(part=>part.body),job.parts.map(compact))
  for(const part of parts)check('part',part.body,part.proof)
  assert.equal(snapshot.items.length,job.command.count)
  for(const [i,item] of snapshot.items.entries()){
    assert.equal(item.transfer,job.transfer)
    assert.equal(item.deleted,command.mode==='delete')
    const record=parts[i].body
    if(item.deleted)assert.deepEqual(record.delete,[item.id])
    else assert.deepEqual(record.write,[[item.id,item.bytes]])
    receipt(node,did,item)
  }
}
function client(provider:Provider,authority:Authority,secret:Uint8Array) {
  return <T=unknown>(action:Action,body:Body={},status=200)=>
    post<T>(provider.origin,action,envelope(provider,authority,secret,action,body),status)
}
async function lease(admin:ReturnType<typeof client>,reader:ReturnType<typeof client>,quota:number|null,used:number){
  await reader('lease/status',{},403)
  const status=await admin<Body>('lease/status')
  assert.equal(status.storageMode,quota===null?'self-hosted':'hosted')
  assert.equal(status.quotaBytes,quota)
  assert.equal(status.freeBytes,quota)
  assert.equal(status.usedBytes,used)
  assert.equal(status.active,false)
  assert.equal(status.order,null)
}

function receipt(node:Provider,did:string,item:RecordItem){
  const {body,signature,publicKeyJwk}=item.receipt
  assert.equal(hash(publicKeyJwk),node.pin)
  assert.ok(verify(node.key,canonical(body),decode(signature)))
  const {id,bytes,seq,deleted,createdAt}=item
  assert.deepEqual(body,{profile:'zweb.storage/1',origin:node.origin,account:did,id,bytes,seq,deleted,createdAt,at:body.at})
  assert.ok(Number.isFinite(Date.parse(String(body.at))))
  if(item.ciphertext!==undefined){
    assert.equal(deleted,false)
    assert.equal(decode(item.ciphertext).length,bytes)
    assert.equal(digest(decode(item.ciphertext)),id)
  }
}

function plan(provider:Provider,mode:'write'|'delete',items:string[]){
  const transfer=encode(seed()),parts:Body[]=[]
  let next:string|null=null,bytes=0
  // One record per part makes skipped, swapped and duplicated requests visible.
  for(let cursor=items.length-1;cursor>=0;cursor--){
    const value=items[cursor]
    const row=mode==='write'?pair(value):[value,0] as const
    parts.unshift({transfer,cursor,next,[mode]:[value]})
    next=hash(['zweb.drive.part/1',transfer,mode,cursor,[row],next])
    bytes+=row[1]
  }
  return {command:{transfer,provider:provider.pin,mode,root:next,count:items.length,bytes},parts,transfer}
}
async function commit(call:ReturnType<typeof client>,job:ReturnType<typeof plan>,head:number){
  const {command,parts,transfer}=job
  const ack=(cursor:number)=>({transfer,cursor,done:cursor===parts.length,head:cursor===parts.length?head+cursor:head})
  assert.deepEqual(await call('start',command),ack(0))
  for(const [i,part] of parts.entries())assert.deepEqual(await call('part',part),ack(i+1))
  // Same transfer, new request signature and nonce. A lost response is safe.
  assert.deepEqual(await call('part',parts.at(-1)),ack(parts.length))
}

const tmp=await mkdtemp(join(tmpdir(),'z-edge-'))
const running=new Map<string,LocalService>()
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const quota=512
async function provider(name:string,config:Record<string,string>={},port=0):Promise<Provider>{
  const env={PATH:process.env.PATH,HOME:tmp,TMPDIR:tmp,...config}
  const instance=await launchLocal({binary,build:false,reuse:false,dataDir:join(tmp,name),port,env})
  assert.ok(instance.owned)
  const origin=instance.url
  running.set(origin,instance)
  const info=await post<{origin:string,publicKeyJwk:{alg:string,kty:string,pub:string}}>(origin,'info',{})
  assert.equal(info.origin,origin)
  const key=decode(info.publicKeyJwk.pub)
  assert.equal(key.length,1952)
  assert.deepEqual(info.publicKeyJwk,{alg:'ML-DSA-65',kty:'AKP',pub:encode(key)})
  return {origin,pin:hash(info.publicKeyJwk),key}
}
async function stop({origin}:Provider){
  await running.get(origin)!.close()
  running.delete(origin)
}
async function restart(name:string,current:Provider,config:Record<string,string>){
  await stop(current)
  const restored=await provider(name,config,Number(new URL(current.origin).port))
  assert.deepEqual(restored,current)
}

try{
  // Inception and roster are local operations before any provider starts.
  const [root,successor,mac,phone,reader,writer]=Array.from({length:6},seed)
  const log=create(root,successor),did=log.did
  const initial=[admin(mac),{key:key(reader),rights:['read']}]
  const offline=policy(log,root,initial,[])
  const hosted={ZWEB_STORAGE_MODE:'hosted'},authorized={...hosted,ZWEB_STORAGE_OWNER:did}
  const a=await provider('primary')
  const b=await provider('replica',{...hosted,ZWEB_FREE_BYTES:String(quota)})
  const spare=await provider('replacement',hosted)
  assert.equal(new Set([a.pin,b.pin,spare.pin]).size,3)
  const roster=[...initial,{key:key(writer),rights:['write']}]
  const first=policy(offline,mac,roster,[a,b,spare])
  // Selecting a shared provider cannot unilaterally allocate storage.
  await client(spare,first,reader)('policy',{},403)
  await restart('replacement',spare,authorized)
  const owner=client(a,first,mac),unconfigured=client(a,offline,reader)
  await unconfigured('policy',{},403)
  assert.deepEqual(await owner('policy'),{authority:first})
  assert.equal((await owner<Snapshot>('list')).quotaBytes,null)

  // A client paired offline can catch up at the explicit origin and pin.
  // It must first obtain and verify the policy that selected the node.
  await unconfigured('list',{},409)
  await post(a.origin,'policy',envelope({...a,pin:b.pin},offline,reader,'policy'),403)
  const latest=await unconfigured<{authority:Authority}>('policy')
  assert.deepEqual(latest.authority,first)
  const readOnly=client(a,latest.authority,reader)
  assert.equal((await readOnly<Snapshot>('list')).head,0)
  await lease(owner,readOnly,null,0)

  // The envelope binds a device, a provider key and origin, an exact command,
  // the complete policy history and a timestamp. Neither cookies nor possession
  // of the public chain grant access. Two concurrent deliveries consume one nonce.
  const signed=envelope(a,first,mac,'list')
  await post(a.origin,'list',signed,403,{Cookie:'arbitrary=ignored'})
  await post(a.origin,'list',signed,403,{Authorization:'Bearer invalid'})
  await post(a.origin,'list',signed,403,{Origin:'https://untrusted.invalid'})
  await post(a.origin,'list',envelope(a,first,mac,'list'),200,{Origin:b.origin})
  await post(a.origin,'list',{...signed,account:did},422)
  await post(a.origin,'list',{...signed,body:{limit:5}},403)
  await post(a.origin,'policy',signed,403)
  await post(b.origin,'list',signed,403)
  for(const destination of [{...a,pin:b.pin},{...a,origin:b.origin}]){
    await post(a.origin,'list',envelope(destination,first,mac,'list'),403)
  }
  for(const skew of [-180000,180000])await post(a.origin,'list',envelope(a,first,mac,'list',{},Date.now()+skew),403)
  await client(a,first,phone)('list',{},403)
  const history=structuredClone(first),grant=structuredClone(first)
  history.bundle.events[0].sig=signature(mac,[])
  grant.events.at(-1)!.body.devices[1].rights.push('write')
  await client(a,history,mac)('list',{},403)
  await client(a,grant,reader)('list',{},403)
  const good=await owner<Snapshot>('list')
  assert.deepEqual(good.items,[])
  const race=await Promise.all([1,2].map(async()=>{
    const r=await fetch(a.origin+'/api/edge/list',{method:'POST',credentials:'omit',redirect:'error',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(signed),signal:AbortSignal.timeout(30000)})
    await r.body?.cancel()
    return r.status
  }))
  assert.deepEqual(race.sort(),[200,409])

  const data=[encode(randomBytes(130)),encode(randomBytes(160))]
  const ids=data.map(id)
  const writeOnly=client(a,first,writer)
  const upload=plan(a,'write',data)
  await readOnly('start',upload.command,403)
  await writeOnly('list',{},403)
  await writeOnly('start',plan(a,'delete',ids).command,403)
  await writeOnly('start',upload.command)
  await writeOnly('part',upload.parts[1],403)
  await writeOnly('part',{...upload.parts[0],write:[data[1]]},403)
  const part=envelope(a,first,writer,'part',upload.parts[0])
  await post(a.origin,'part',{...part,body:{...part.body,write:[encode(randomBytes(130))]}},403)
  await post(a.origin,'part',part)
  assert.deepEqual((await readOnly<Snapshot>('list')).items,[])
  await owner('part',upload.parts[1],403)
  await owner('cancel',{transfer:upload.transfer},403)
  await owner('start',plan(a,'write',data).command,409)
  await writeOnly('cancel',{transfer:upload.transfer})
  await writeOnly('part',upload.parts[1],403)
  const written=plan(a,'write',data)
  await commit(writeOnly,written,0)
  const snapshot=await readOnly<Snapshot>('list')
  evidence(a,first,key(writer),written,snapshot)
  const firstPage=await readOnly<Snapshot>('list',{limit:1})
  assert.deepEqual(firstPage.items,snapshot.items.slice(0,1))
  assert.deepEqual(firstPage.writes,snapshot.writes)
  await writeOnly('read',{id:ids[0]},403)
  const read=await readOnly<{items:RecordItem[]}>('read',{ids})
  for(const item of read.items)receipt(a,did,item)
  assert.deepEqual(read.items.map(i=>i.ciphertext),data)
  const outsider=seed(),other=policy(create(seed(),seed()),seed(),[admin(outsider)],[a])
  // Even a fresh valid device signature cannot replace a controller signature.
  await client(a,other,outsider)('list',{},403)
  const alternate=seed()
  const stranger=client(a,policy(create(alternate,seed()),alternate,[admin(outsider)],[a]),outsider)
  assert.deepEqual((await stranger<Snapshot>('list')).items,[])
  await stranger('read',{id:ids[0]},404)

  // Only an enrolled administrator can add a device. A signed reader
  // promotion is still unauthorized. A competing valid sibling is a fork.
  const linked=[...roster,admin(phone)]
  const delegated=policy(first,mac,linked,[a,b])
  const forged=policy(first,reader,linked,[a,b])
  await client(a,forged,phone)('policy',{},403)
  const mobile=client(a,delegated,phone)
  assert.deepEqual(await mobile('policy'),{authority:delegated})
  assert.deepEqual(await owner('policy'),{authority:delegated})
  await owner('list',{},409)
  await client(a,policy(first,mac,[admin(mac)],[a,b]),mac)('policy',{},409)
  // Even when the first contact is a withdrawal, a delayed enrollment
  // cannot enable record operations on that provider.
  await client(spare,delegated,phone)('policy')
  await client(spare,first,mac)('list',{},409)
  assert.deepEqual(await client(spare,first,reader)('policy'),{authority:delegated})
  await client(spare,offline,reader)('policy',{},403)

  const second=client(b,delegated,phone)
  assert.equal((await second<Snapshot>('list')).quotaBytes,quota)
  await second('start',plan(b,'write',[encode(randomBytes(quota+1))]).command,413)
  const replica=plan(b,'write',data)
  await commit(second,replica,0)
  await lease(second,client(b,delegated,reader),quota,replica.command.bytes)
  const replicaRead=await second<RecordItem>('read',{id:ids[0]})
  receipt(b,did,replicaRead)
  assert.throws(()=>receipt(a,did,replicaRead))
  assert.equal(replicaRead.ciphertext,data[0])

  // A replacement gets exactly the verified data while the original is down.
  await stop(a)
  const added=policy(delegated,phone,linked,[a,b,spare])
  const fallback=client(b,added,phone)
  const migrated=client(spare,added,phone)
  assert.equal((await client(spare,added,reader)<Snapshot>('list')).quotaBytes,null)
  evidence(b,delegated,key(phone),replica,await fallback<Snapshot>('list'))
  const surviving=await fallback<{items:RecordItem[]}>('read',{ids})
  for(const item of surviving.items)receipt(b,did,item)
  const replacement=plan(spare,'write',surviving.items.map(i=>i.ciphertext!))
  await commit(migrated,replacement,0)
  evidence(spare,added,key(phone),replacement,await migrated<Snapshot>('list'))
  const copy=await migrated<{items:RecordItem[]}>('read',{ids})
  assert.deepEqual(copy.items.map(i=>i.ciphertext),data)
  for(const item of copy.items)receipt(spare,did,item)

  // Withdraw a destination, revoke a device mid-transfer and persist both the
  // high water mark and the nonce window across a fresh provider process.
  const retired=policy(added,phone,linked,[spare])
  const withdrawn=client(b,retired,phone)
  await withdrawn('policy')
  await withdrawn('policy')
  await withdrawn('list',{},403)
  await fallback('list',{},409)
  const interrupted=plan(spare,'write',[encode(randomBytes(60)),encode(randomBytes(80))])
  const oldMac=client(spare,added,mac)
  await oldMac('start',interrupted.command)
  await oldMac('part',interrupted.parts[0])
  const revoked=policy(retired,phone,[admin(phone)],[spare])
  const survivor=client(spare,revoked,phone)
  await survivor('policy')
  await oldMac('part',interrupted.parts[1],409)
  await oldMac('policy',{},403)
  await client(spare,revoked,mac)('list',{},403)
  const revived=policy(revoked,phone,[admin(phone),admin(mac)],[spare])
  await client(spare,revived,phone)('policy',{},422)
  await survivor('part',interrupted.parts[1],403)
  const fresh=envelope(spare,revoked,phone,'list')
  assert.equal((await post<Snapshot>(spare.origin,'list',fresh)).head,2)
  await restart('replacement',spare,authorized)
  await post(spare.origin,'list',fresh,409)
  await oldMac('policy',{},403)
  await migrated('list',{},409)
  const extra=encode(randomBytes(90))
  await commit(survivor,plan(spare,'write',[extra]),2)

  // Rotation starts a new policy epoch under the precommitted successor.
  const recovery=seed()
  const rotated=policy(rotate(log,successor,seed()),successor,[admin(recovery)],[spare])
  const recovered=client(spare,rotated,recovery)
  const prior=await recovered<RecordItem>('read',{id:id(extra)})
  receipt(spare,did,prior)
  assert.equal(prior.ciphertext,extra)
  await survivor('list',{},409)
  await survivor('policy',{},403)
  const removal=plan(spare,'delete',[...ids,id(extra)])
  await commit(recovered,removal,3)
  const final=await recovered<Snapshot>('list')
  assert.equal(final.usedBytes,0)
  assert.equal(final.items.length,3)
  evidence(spare,rotated,key(recovery),removal,final)
  const page=await recovered<Snapshot>('list',{limit:1})
  assert.deepEqual(page.items,final.items.slice(0,1))
  // Earlier pages include the signed final part as proof of completion.
  const signedParts=final.deletions[removal.transfer].parts
  assert.deepEqual(page.deletions[removal.transfer].parts,[signedParts[0],signedParts.at(-1)])
  await recovered('read',{id:id(extra)},404)
  const resurrection=plan(spare,'write',[extra])
  await recovered('start',resurrection.command)
  await recovered('part',resurrection.parts[0],409)
  assert.equal((await recovered<Snapshot>('list')).usedBytes,0)
  console.log('Independent DID client verified portable authorization, role limits, hosted and self-hosted capacity, provider replacement, receipt pins, revocation, replay persistence, rotation and signed transfers.')
}finally{
  await Promise.all([...running.values()].map(value=>value.close()))
  await rm(tmp,{recursive:true,force:true})
}
