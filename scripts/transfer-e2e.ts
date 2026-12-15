// A disposable hosted wallet. Construct the signed chain independently of
// the browser planner and test authorization at the actual HTTP boundary.
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {Database} from 'bun:sqlite'
import {client,hash,type Fields,type Ticket} from './decisive-client.ts'
import {launchLocal,type LocalService} from './local.ts'
import {fingerprint,recordID,verifyReceipt,type RecordItem,type StoragePublicKey} from '../packages/dwn/index.ts'

const start='/api/dwn/transfer/start',part='/api/dwn/transfer/part',cancel='/api/dwn/transfer/cancel'
const read='/api/dwn/read',list='/api/dwn/list'
const token=(bytes=32)=>randomBytes(bytes).toString('base64url')
const refused=(request:Promise<unknown>,status=/ (400|401|403|404|409|410|413|422) /)=>assert.rejects(request,status)
const quota=1024
const root=await mkdtemp(join(tmpdir(),'z-transfer-'))
const dataDir=join(root,'db')
const options={
  binary:join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5'),
  port:0,reuse:false,build:false,dataDir,
  env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,ZWEB_STORAGE_MODE:'hosted',ZWEB_FREE_BYTES:String(quota)}
}

// Inspect only opaque refs on this isolated service. A cancelled transfer
// must release the physical objects even though it never appeared in /list.
function refs(){
  const db=new Database(join(dataDir,'realm.sqlite'),{readonly:true})
  try{return db.query('SELECT ref FROM web5_dwn_object ORDER BY ref').values().flat() as string[]}
  finally{db.close()}
}
function plan(provider:string,mode:'write'|'delete',...groups:string[][]){
  const transfer=token()
  const count=groups.flat().length
  let cursor=count,bytes=0,next:string|null=null
  const parts:Fields[]=[]
  for(const group of groups.reverse()){
    cursor-=group.length
    const entries=group.map(value=>{
      if(mode==='delete')return [value,0]
      const size=Buffer.from(value,'base64url').length
      bytes+=size
      return [recordID(value),size]
    })
    parts.unshift({transfer,cursor,next,[mode]:group})
    next=hash(['zweb.drive.part/1',transfer,mode,cursor,entries,next])
  }
  return {command:{transfer,provider,mode,count,bytes,root:next},parts,transfer}
}
type Snapshot={head:number,usedBytes:number,items:RecordItem[],publicKeyJwk:StoragePublicKey,quotaBytes:number}
let service:LocalService|undefined
try{
  service=await launchLocal(options)
  assert.ok(service.owned)
  const origin=service.url
  const owner=client(origin),other=client(origin),another=client(origin),anonymous=client(origin)
  const {user:{id:account}}=await owner.auth('register',{name:'Owner'})
  await other.auth('register',{name:'Other wallet'})
  const ticket=await another.post('/api/auth/login/options') as Ticket
  assert.equal((await another.post('/api/auth/login/verify',owner.credential('login',ticket))).user.id,account)
  const state=()=>owner.post(list) as Promise<Snapshot>
  const empty=await state()
  assert.equal(empty.quotaBytes,quota)
  assert.deepEqual(empty.items,[])
  const scope={origin,account,publicKeyJwk:empty.publicKeyJwk}
  const provider=fingerprint(scope.publicKeyJwk)
  async function approve(command:Fields){
    const {approvalId}=await owner.auth('approve',{digest:hash(['web5.command.v1',start,command])})
    return {...command,approvalId}
  }
  const send=(body:Fields)=>owner.post(part,body)
  const write=(...groups:string[][])=>plan(provider,'write',...groups)
  const [a,b,c]=[token(96),token(80),token(64)]
  const ids=[a,b,c].map(recordID)
  const {command,transfer,parts:[first,last]}=write([a,b],[c])
  const ack=(cursor:number,done=false,head=0)=>({transfer,cursor,done,head})

  // No unauthorized grant, provider substitution, or reservation beyond quota.
  await refused(owner.signed(start,write([token(quota+1)]).command),/ 413 /)
  await refused(owner.signed(start,{...command,provider:hash('different signer')}))
  await refused(owner.post(start,command),/ 403 /)
  await refused(anonymous.post(part,first),/ 401 /)
  assert.deepEqual(refs(),[])
  const signed=await approve(command)
  await refused(owner.post(start,{...signed,root:hash('changed')}),/ 403 /)
  for(const session of [other,another])await refused(session.post(start,signed))
  assert.deepEqual(await owner.post(start,signed),ack(0))
  assert.deepEqual(await owner.post(start,signed),ack(0))
  await refused(owner.post(start,{...signed,approvalId:token()}))
  await refused(owner.post(start,{...signed,bytes:command.bytes+1}))
  await refused(owner.post('/api/dwn/grant',{id:ids[0],bytes:96,approvalId:signed.approvalId}),/ 403 /)
  const deliver=async(secret:string)=>{
    const res=await fetch(origin+'/api/dwn/deliver',{method:'POST',redirect:'error',
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+secret},body:JSON.stringify({ciphertext:a})})
    await res.body?.cancel()
    assert.equal(res.status,403)
  }
  await deliver(transfer)
  for(const session of [other,another]){
    await refused(session.post(start,signed))
    await refused(session.post(part,first))
  }
  // A different tenant's cancellation sees precisely the same result as
  // cancelling an unknown transfer. A second session cannot cancel ours.
  assert.deepEqual(await other.post(cancel,{transfer}),await other.post(cancel,{transfer:token()}))
  await refused(another.post(cancel,{transfer}),/ 403 /)
  for(const change of [
    last,{...first,cursor:1},{...first,next:null},{...first,next:hash('changed')},
    {...first,write:[b,a]},{...first,write:[a,c]},{...first,write:[a,b,c]},
    {...first,transfer:token()},{...first,delete:ids},{...first,account},
    {...first,write:Array(257).fill(a)},{transfer,cursor:0,write:[a,b]}
  ])await refused(send(change))
  assert.deepEqual(refs(),[])
  assert.deepEqual(await send(first),ack(2))
  const staged=refs()
  assert.equal(staged.length,4) // two ciphertexts and two signed receipts
  assert.deepEqual(await state(),empty)
  await refused(owner.post(read,{id:ids[0]}),/ 404 /)
  await refused(owner.post(read,{ids:ids.slice(0,2)}),/ 404 /)
  await refused(send({...first,write:[a,c]}))
  await refused(send({...last,write:[a]}))
  await refused(another.post(part,last))
  await refused(other.post(part,last))

  // A lost part response followed by server restart must not duplicate
  // staged objects or require another approval. Simultaneous final retries
  // return one committed result with precisely one sequence per record.
  await service.close()
  service=await launchLocal({...options,port:Number(new URL(origin).port)})
  assert.equal(service.url,origin)
  assert.deepEqual(await owner.post(start,signed),ack(2))
  assert.deepEqual(await send(first),ack(2))
  assert.deepEqual(refs(),staged)
  assert.deepEqual(await state(),empty)
  const final=ack(3,true,3)
  assert.deepEqual(await Promise.all([send(last),send(last)]),[final,final])
  assert.deepEqual(await owner.post(start,signed),final)
  assert.deepEqual(await send(last),final)
  await refused(send({...last,write:[b]}))
  await refused(another.post(part,last))
  await refused(other.post(read,{id:ids[0]}),/ 404 /)
  assert.equal((await other.post(list)).head,0)
  const published=await state()
  assert.equal(published.head,3)
  assert.equal(published.usedBytes,command.bytes)
  assert.deepEqual(published.items.map(item=>[item.seq,item.id,item.deleted]),ids.map((id,i)=>[i+1,id,false]))
  for(const item of published.items)await verifyReceipt(item,scope)
  const ordered=await owner.post(read,{ids:[ids[2],ids[0],ids[1]]})
  assert.deepEqual((ordered.items as Fields[]).map(item=>item.ciphertext),[c,a,b])
  const committed=refs()
  assert.equal(committed.length,6)
  await refused(owner.signed(start,write([token(quota-command.bytes+1)]).command),/ 413 /)

  // A valid signature cannot make inconsistent totals or duplicate IDs
  // correct. Neither a rejected part nor an explicit cancel leaks a blob.
  const x=token(96),y=token(96)
  for(const invalid of [
    {...write([x]),fields:{bytes:95}},
    {...write([x]),fields:{count:2}},
    {...write([x,x]),fields:{}},
    {...write([x],[x]),fields:{}},
    {...plan(provider,'delete',[ids[0]],[recordID(x)]),fields:{}}
  ]){
    const body=await approve({...invalid.command,...invalid.fields})
    await owner.post(start,body)
    for(const before of invalid.parts.slice(0,-1))await send(before)
    const partial=refs()
    await refused(send(invalid.parts.at(-1)!))
    assert.deepEqual(refs(),partial)
    assert.deepEqual(await state(),published)
    await owner.post(cancel,{transfer:invalid.transfer})
    await refused(owner.post(start,body))
    await refused(send(invalid.parts[0]))
    assert.deepEqual(refs(),committed)
  }

  // A new approved selection supersedes pending work. A separate committed
  // edit invalidates a staged transfer built on a now stale wallet head.
  const pending=write([x],[y])
  await owner.signed(start,pending.command)
  await send(pending.parts[0])
  assert.ok(refs().length>committed.length)
  // A fresh proof may not overwrite a previously published selection's
  // authorization by reusing its transfer ID after the last ack is gone.
  await refused(owner.signed(start,command),/ 409 /)
  const newer=write([y],[x])
  await owner.signed(start,newer.command)
  assert.deepEqual(refs(),committed)
  await refused(send(pending.parts[1]))
  await send(newer.parts[0])
  const path='/api/dwn/write',edit={ciphertext:token(80)}
  const challenge=await another.post('/api/auth/approve/options',{digest:hash(['web5.command.v1',path,edit])})
  const proof=await another.post('/api/auth/approve/verify',owner.credential('approve',challenge))
  await another.post(path,{...edit,approvalId:proof.approvalId})
  await refused(send(newer.parts[1]))
  await refused(owner.post(read,{id:recordID(y)}),/ 404 /)
  assert.equal((await state()).head,4)

  // Deletes publish tombstones atomically. A delivery token granted before
  // publication cannot resurrect a removed ciphertext.
  const grant=await owner.signed('/api/dwn/grant',{id:ids[0],bytes:96})
  const deletion=plan(provider,'delete',[ids[0]],ids.slice(1))
  const prior=await state()
  await owner.signed(start,deletion.command)
  await send(deletion.parts[0])
  assert.deepEqual(await state(),prior)
  assert.equal((await owner.post(read,{id:ids[0]})).ciphertext,a)
  const removed=await send(deletion.parts[1])
  assert.deepEqual(removed,{transfer:deletion.transfer,cursor:3,done:true,head:7})
  assert.deepEqual(await send(deletion.parts[1]),removed)
  await deliver(String(grant.token))
  const after=await state()
  assert.equal(after.head,7)
  assert.equal(after.usedBytes,80)
  assert.deepEqual(after.items.slice(1).map(row=>[row.seq,row.id,row.deleted]),ids.map((id,i)=>[5+i,id,true]))
  for(const item of after.items)await verifyReceipt(item,scope)
  for(const id of ids)await refused(owner.post(read,{id}),/ 404 /)
  const retained=refs()
  assert.equal(retained.length,3) // only the deletion receipts remain external
  assert.ok(committed.every(ref=>!retained.includes(ref)))
  const resurrection=write([a])
  await owner.signed(start,resurrection.command)
  await refused(send(resurrection.parts[0]))
  assert.deepEqual(await state(),after)

  // Logging back in with exactly the same authenticator issues a new
  // session. No other session can adopt the interrupted transfer.
  const interrupted=write([x],[y])
  await owner.signed(start,interrupted.command)
  await send(interrupted.parts[0])
  await owner.post('/api/auth/logout')
  assert.deepEqual(refs(),retained)
  await refused(send(interrupted.parts[1]),/ 401 /)
  assert.equal((await owner.auth('login')).user.id,account)
  await refused(send(interrupted.parts[1]))
  await refused(another.post(part,interrupted.parts[1]))
  const fresh=write([y])
  await owner.signed(start,fresh.command)
  await owner.post(cancel,{transfer:fresh.transfer})
  assert.deepEqual(await state(),after)
  assert.deepEqual(refs(),retained)
  console.log('Transfer authorization, scope, integrity, quota, cancellation, restart, atomic commit and replay checks passed.')
}finally{
  await service?.close()
  await rm(root,{recursive:true,force:true})
}
