// Real IndexedDB in a temporary browser. Only in-memory client assets are
// reachable. The independent verifier and the test provider run in Bun.
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {resolve} from 'node:path'
import {chromium,webkit,type Page} from 'playwright'
import {create,rotate} from '../packages/identity/index.ts'
import {hash} from '../packages/kernel/index.ts'
import {jwk} from '../packages/pq/index.ts'
import {admin,advance,deviceKey,genesis,sign,type Authority} from '../packages/wallet/authority.ts'
import {fingerprint,recordID,verifyReceipt,type RecordItem} from '../packages/dwn/index.ts'
import {openFile,openFileChunks,openManifest,sealFile,storedBytes} from '../packages/dwn/drive.ts'
import type {Wallet} from '../apps/console/src/local-vault.ts'
import type {LocalReply} from '../apps/console/src/local-records.ts'

type Store=typeof import('../apps/console/src/local-records.ts')
type Action='list'|'read'|'start'|'part'|'cancel'|'batch'
type Body=Record<string,unknown>
const url='https://offline.invalid'
const controller=randomBytes(32),writer=randomBytes(32),reader=randomBytes(32),files=randomBytes(32)
const provider=randomBytes(32),publicKeyJwk=jwk(provider)
const service={origin:'https://replica.invalid',pin:fingerprint(publicKeyJwk)}
const successor=randomBytes(32)
const bundle=create(controller,successor)
const owner=admin(deviceKey(writer))
const authority=genesis(bundle,controller,[owner,{key:deviceKey(reader),rights:['read']}],[service])

async function client(page:Page,key=writer,policy:Authority=authority){
  const handle=await page.evaluateHandle(async({script,seedBytes,fileBytes,authority})=>{
    const store:Store=await import(script)
    const seed=new Uint8Array(seedBytes),files=new Uint8Array(fileBytes)
    let locked=false
    const wallet:Wallet={
      did:authority.bundle.did,name:'Offline',authority,seed,files,
      get locked(){return locked},
      confirm:async()=>{throw Error('The record store must not prompt for another approval.')},
      update:async()=>{throw Error('Unexpected policy update.')},
      rotate:async()=>{throw Error('Unexpected controller rotation.')},
      lock(){locked=true;seed.fill(0);files.fill(0)}
    }
    return {store,wallet}
  },{script:url+'/records.js',seedBytes:[...key],fileBytes:[...files],authority:policy})
  function call<A extends Action,B extends Body=Body>(action:A,body?:B):Promise<LocalReply<A,B>>
  function call(action:Action,body?:Body){
    return handle.evaluate(({store,wallet},args)=>store.local(wallet,args.action,args.body),{action,body})
  }
  return {
    call,
    scope:()=>handle.evaluate(({store,wallet})=>store.localScope(wallet)),
    ingest:(body:Body)=>handle.evaluate(({store,wallet},data)=>store.ingest(wallet,'batch',data),body),
    tombstones:(rows:RecordItem[])=>handle.evaluate(({store,wallet},data)=>store.importDeleted(wallet,data),rows),
    lock:()=>handle.evaluate(({wallet})=>wallet.lock())
  }
}

// Corrupt only this disposable profile, independent of the record protocol.
async function damage(page:Page,did:string,id?:string){
  await page.evaluate(({did,id})=>new Promise<void>((resolve,reject)=>{
    const open=indexedDB.open('zweb.local-records/1')
    open.onerror=()=>reject(open.error)
    open.onsuccess=()=>{
      const db=open.result,name=id?'blobs':'state'
      const tx=db.transaction(name,'readwrite')
      tx.onabort=()=>reject(tx.error)
      tx.oncomplete=()=>resolve()
      const store=tx.objectStore(name)
      const key=id?[did,id]:did
      const get=store.get(key)
      get.onsuccess=()=>{
        const value=get.result
        if(id)store.put((value[0]==='A'?'B':'A')+value.slice(1),key)
        else {
          value.state.usedBytes++
          store.put(value,key)
        }
      }
      db.close()
    }
  }),{did,id})
}

function plan(pin:string,mode:'write'|'delete',...groups:string[][]){
  const transfer=randomBytes(32).toString('base64url')
  const count=groups.flat().length
  let cursor=count,bytes=0,next:string|null=null
  const parts:Body[]=[]
  for(const values of groups.reverse()){
    cursor-=values.length
    const pairs=values.map(data=>{
      if(mode==='delete')return [data,0]
      bytes+=storedBytes(data)
      return [recordID(data),storedBytes(data)]
    })
    parts.unshift({transfer,cursor,next,[mode]:values})
    next=hash(['zweb.drive.part/1',transfer,mode,cursor,pairs,next])
  }
  return {start:{transfer,mode,provider:pin,bytes,count,root:next},parts}
}

const entry=resolve(import.meta.dir,'../apps/console/src/local-records.ts')
const build=await Bun.build({entrypoints:[entry],target:'browser',format:'esm'})
assert.ok(build.success&&build.outputs.length===1)
const script=await build.outputs[0].text()
const engine=Bun.argv.includes('--webkit')?webkit:chromium
const browser=await engine.launch()
try {
  const external:string[]=[]
  const page=await browser.newPage({serviceWorkers:'block'})
  await page.route('**/*',route=>{
    const request=route.request(),target=request.url()
    if(request.method()==='GET'){
      if(target===url+'/')return route.fulfill({contentType:'text/html',body:'<!doctype html><title>Offline</title>'})
      if(target===url+'/records.js')return route.fulfill({contentType:'text/javascript',body:script})
    }
    external.push(new URL(target).pathname)
    return route.abort()
  })
  await page.goto(url)
  const {call,scope}=await client(page)
  const pin=await scope()
  assert.equal(pin.account,bundle.did)
  assert.equal(pin.origin,url)
  const providerPin=fingerprint(pin.publicKeyJwk)
  const empty=await call('list')
  assert.equal(empty.cursor,0)
  assert.equal(empty.storageMode,'self-hosted')
  assert.equal(empty.quotaBytes,null)
  assert.equal(empty.usedBytes,0)

  // Use a genuine encrypted file and enough independent opaque records to
  // span two upload requests and three receipt pages.
  const key=await crypto.subtle.importKey('raw',files,{name:'AES-GCM'},false,['encrypt','decrypt'])
  const text=crypto.randomUUID()
  const [file]=await sealFile(key,bundle.did,new File([text],'offline.txt'))
  const records=[file,...Array.from({length:256},()=>randomBytes(64).toString('base64url'))]
  const ids=records.map(recordID)
  const cancelled=plan(providerPin,'write',[file],[records[1]])
  await call('start',cancelled.start)
  await call('part',cancelled.parts[0])
  await call('cancel',{transfer:cancelled.start.transfer})
  await assert.rejects(call('part',cancelled.parts[1]))
  assert.deepEqual(await call('list'),empty)
  const duplicate=plan(providerPin,'write',[file],[file])
  await call('start',duplicate.start)
  await call('part',duplicate.parts[0])
  await assert.rejects(call('part',duplicate.parts[1]))
  assert.deepEqual(await call('list'),empty)

  const {start,parts:[first,last]}=plan(providerPin,'write',records.slice(0,256),records.slice(256))
  await assert.rejects(call('start',{...start,provider:hash('other')}))
  await assert.rejects(call('start',{...start,approvalId:'hosted'}))
  const begun=await call('start',start)
  assert.deepEqual(await call('start',start),begun)
  await assert.rejects(call('part',last))
  await assert.rejects(call('part',{...first,next:null}))
  const partial=await call('part',first)
  assert.equal(partial.cursor,256)
  assert.equal(partial.done,false)
  assert.deepEqual(await call('part',first),partial)
  await assert.rejects(call('part',{...last,write:[file]}))
  assert.deepEqual(await call('list'),empty)
  await assert.rejects(call('read',{id:ids[0]}))
  const [published,retry]=await Promise.all([call('part',last),call('part',last)])
  assert.deepEqual(published,retry)
  assert.equal(published.head,records.length)
  assert.equal(published.done,true)

  await page.reload()
  const reopened=await client(page)
  assert.deepEqual(await reopened.scope(),pin)
  const listed:string[]=[]
  for(;;){
    const snapshot=await reopened.call('list',{after:listed.length,limit:100})
    assert.ok(snapshot.items.length>0&&snapshot.items.length<=100)
    assert.equal(snapshot.usedBytes,start.bytes)
    for(const row of snapshot.items){
      await verifyReceipt(row,pin)
      assert.match(row.prefix??'',/^[a-zA-Z0-9_-]{11}$/)
      assert.ok(!('ciphertext' in row))
      listed.push(row.id)
      assert.equal(row.seq,listed.length)
    }
    assert.equal(snapshot.cursor,listed.length)
    if(!snapshot.more)break
  }
  assert.deepEqual(listed,ids)
  const several=await reopened.call('read',{ids:[ids[1],ids[0]]})
  assert.equal(several.items[0].ciphertext,records[1])
  assert.equal(several.items[1].ciphertext,file)
  const row=await reopened.call('read',{id:ids[0]})
  await verifyReceipt(row,pin)
  const manifest=await openManifest(key,bundle.did,row.id,row.ciphertext)
  const decrypted=await openFile(key,bundle.did,manifest,async()=>{throw Error('Unexpected chunk')})
  assert.equal(await decrypted.text(),text)

  // A failed deletion and a forged provider receipt must not retire a valid record.
  await assert.rejects(reopened.call('batch',{delete:[ids[0],hash('unknown')]}))
  assert.equal((await reopened.call('read',{id:ids[0]})).ciphertext,file)
  const device=await client(page,reader)
  const incoming=randomBytes(72).toString('base64url')
  await assert.rejects(device.call('batch',{write:[incoming]}))
  await assert.rejects(device.call('batch',{delete:[ids[0]]}))
  await assert.rejects(device.ingest({delete:[ids[0]]}))
  const {items}=await device.ingest({write:[incoming]})
  assert.equal(items[0].id,recordID(incoming))
  const {id,bytes,createdAt}=items[0]
  const removed={id,bytes,seq:5,createdAt,deleted:true}
  const body={...removed,profile:'zweb.storage/1' as const,account:bundle.did,origin:service.origin,at:new Date().toISOString()}
  const receipt={publicKeyJwk,body,signature:sign(provider,body)}
  for(const changed of [{...body,origin:url},{...body,account:hash('other')}]) {
    await assert.rejects(device.tombstones([{...removed,receipt:{publicKeyJwk,body:changed,signature:sign(provider,changed)}}]))
  }
  await assert.rejects(device.tombstones([{...removed,receipt:{...receipt,signature:sign(writer,body)}}]))
  assert.equal((await device.call('read',{id})).ciphertext,incoming)
  await device.tombstones([{...removed,receipt}])
  await assert.rejects(device.call('read',{id}))
  await assert.rejects(device.ingest({write:[incoming]}))

  // A deletion can arrive before any copy of the ciphertext. A stale replica
  // must not bring that record back, even after replaying the deletion.
  const missing=randomBytes(72).toString('base64url')
  const unseen={...removed,id:recordID(missing),seq:6}
  const signed={...body,...unseen}
  const tombstone={...unseen,receipt:{publicKeyJwk,body:signed,signature:sign(provider,signed)}}
  const snapshot=await device.call('list',{limit:1})
  await device.tombstones([tombstone])
  await device.tombstones([tombstone])
  const delta=await device.call('list',{after:snapshot.head})
  assert.equal(delta.usedBytes,snapshot.usedBytes)
  assert.equal(delta.items.length,1)
  assert.equal(delta.items[0].id,unseen.id)
  assert.ok(delta.items[0].deleted)
  await verifyReceipt(delta.items[0],pin)
  await assert.rejects(device.ingest({write:[missing]}))

  // A staged deletion must leave the previous live records visible and charged.
  const before=await reopened.call('list')
  const deletion=plan(providerPin,'delete',[ids[1]],[ids[2]])
  await reopened.call('start',deletion.start)
  await reopened.call('part',deletion.parts[0])
  assert.equal((await reopened.call('read',{id:ids[1]})).ciphertext,records[1])
  assert.equal((await reopened.call('list')).usedBytes,before.usedBytes)
  await reopened.call('part',deletion.parts[1])
  const retired=await reopened.call('list',{after:before.head})
  assert.equal(retired.usedBytes,before.usedBytes-128)
  assert.equal(retired.items.length,2)
  for(const [i,row] of retired.items.entries()){
    assert.equal(row.id,ids[i+1])
    assert.equal(row.deleted,true)
    await verifyReceipt(row,pin)
    await assert.rejects(reopened.call('read',{id:row.id}))
  }

  // A signed policy extension must invalidate staged work, stale grants and
  // competing branches. Rotation preserves accessibility and the receipt key.
  const stale=plan(providerPin,'delete',[ids[0]],[ids[3]])
  await reopened.call('start',stale.start)
  await reopened.call('part',stale.parts[0])
  const updated=await client(page,writer,advance(authority,writer,{devices:[owner]}))
  assert.equal((await updated.call('read',{id:ids[0]})).ciphertext,file)
  await assert.rejects(updated.call('part',stale.parts[1]))
  await assert.rejects(device.call('list'))
  const fork=await client(page,writer,advance(authority,writer,{services:[]}))
  await assert.rejects(fork.call('list'))
  const rotated=()=>genesis(rotate(bundle,successor,randomBytes(32)),successor,[owner])
  const latest=rotated()
  const current=await client(page,writer,latest)
  assert.deepEqual(await current.scope(),pin)
  assert.equal((await current.call('read',{id:ids[0]})).ciphertext,file)
  await assert.rejects(updated.call('list'))
  const rival=await client(page,writer,rotated())
  await assert.rejects(rival.call('list'))

  // Cross the per-message cap with one file while keeping each part small.
  if(Bun.argv.includes('--large')){
    const source=randomBytes(33*1024*1024+1)
    const encrypted=await sealFile(key,bundle.did,new File([source],'large.bin'),'folder/nested/large.bin')
    const groups:string[][]=[]
    for(let i=0;i<encrypted.length;i+=16)groups.push(encrypted.slice(i,i+16))
    const job=plan(providerPin,'write',...groups)
    assert.ok(job.start.bytes>32*1024*1024)
    await current.call('start',job.start)
    for(const part of job.parts)await current.call('part',part)
    const read=async(id:string)=>(await current.call('read',{id})).ciphertext
    const root=recordID(encrypted.at(-1)!)
    const manifest=await openManifest(key,bundle.did,root,await read(root),read)
    assert.equal(manifest.path,'folder/nested/large.bin')
    let start=0
    for await(const data of openFileChunks(key,bundle.did,manifest,read)){
      assert.ok(source.subarray(start,start+data.length).equals(data))
      start+=data.length
    }
    assert.equal(start,source.length)
    console.log(engine.name(),'authenticated a 33 MiB file across',groups.length,'parts.')
  }

  // A device signing key is not an account identifier.
  const second=randomBytes(32)
  const other=await client(page,writer,genesis(create(second,randomBytes(32)),second,[admin(deviceKey(writer))]))
  assert.equal((await other.call('list')).cursor,0)
  await assert.rejects(other.call('read',{id:ids[0]}))
  const wrong=await client(page,randomBytes(32),latest)
  await assert.rejects(wrong.call('list'))
  await damage(page,bundle.did,ids[0])
  await assert.rejects(current.call('read',{id:ids[0]}),/integrity/)
  await damage(page,bundle.did)
  await assert.rejects(current.call('list'),/integrity/)
  await current.lock()
  await assert.rejects(current.call('list'),/Unlock/)
  assert.deepEqual(external,[])
  console.log(engine.name(),'offline IndexedDB verified 257 signed rows, atomic replay, reload, read-only import, deletion integrity and rotation.')
} finally {await browser.close()}
