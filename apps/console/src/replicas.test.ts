import {test,expect} from 'bun:test'
import {fixtureSigner} from '../../../scripts/fixture-signature.ts'
import {fingerprint,recordID,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {sealFile,storedBytes} from '../../../packages/dwn/drive.ts'
import {create} from '../../../packages/identity/index.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {admin,advance,deviceKey,encode,genesis,verifyAuthority,type Authority,type Service} from '../../../packages/wallet/authority.ts'
import {ProviderUnavailable} from '../../../packages/wallet/provider.ts'
import {checkHistory,type Snapshot} from './replica-ledger'
import type {Wallet} from './local-vault'
import {Replication} from './replicas'

const seed=(n:number)=>new Uint8Array(32).fill(n)
const identity=create(seed(1),seed(2)),did=identity.did
const devices=[admin(deviceKey(seed(3)))]
const keys=seed(4)
type Input={transfer:string,root:string,after:number,ids:string[],cursor:number,next:string|null,write?:string[],delete?:string[]}
type RecordData=RecordItem&{prefix:string}
type Io=NonNullable<ConstructorParameters<typeof Replication>[1]>

// Disposable peers implement only the storage boundary. Real signed policy
// histories, encrypted files, content IDs and storage commitments cross it.
function peer(n:number){
  const signer=fixtureSigner(seed(n)),origin='https://node'+n+'.example'
  const scope:Scope={origin,account:did,publicKeyJwk:{kty:'AKP',alg:'ML-DSA-65',pub:signer.publicKey}}
  const service={origin,pin:fingerprint(scope.publicKeyJwk)}
  const rows=new Map<string,RecordData>(),blobs=new Map<string,string>()
  let head=0,root:string|null=null,stage:string[]=[]
  const state={
    service,scope,rows,blobs,offline:false,denied:false,tamper:false,unverified:false,unknownWriter:false,loseReply:false,
    policies:[] as Authority[],extension:undefined as Authority|undefined,starts:0,parts:0,reads:0,cursors:[] as number[]
  }
  function save(value:string,deleted=false){
    const id=deleted?value:recordID(value)
    const ciphertext=deleted?blobs.get(id)!:value
    const createdAt=new Date(0).toISOString()
    const row={id,seq:++head,createdAt,bytes:storedBytes(ciphertext),deleted}
    const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',origin,account:did,at:createdAt,...row}
    const receipt={body,signature:signer.sign(body),publicKeyJwk:scope.publicKeyJwk}
    rows.set(id,{...row,receipt,prefix:encode(Buffer.from(ciphertext,'base64url').subarray(0,8))})
    if(deleted)blobs.delete(id)
    else blobs.set(id,ciphertext)
  }
  async function call(action:string,input:Input,a?:Authority){
    if(state.offline)throw new ProviderUnavailable()
    if(state.denied)throw Object.assign(Error('denied'),{status:403})
    switch(action){
      case 'policy':
        state.policies.push(a!)
        return {authority:state.extension??a}
      case 'list':{
        state.cursors.push(input.after)
        const available=[...rows.values()].filter(r=>r.seq>input.after).sort((x,y)=>x.seq-y.seq).slice(0,3)
        const cursor=available.at(-1)?.seq??input.after
        const held=(row:RecordItem)=>row.deleted?state.unverified:state.unknownWriter
        return {head,cursor,more:cursor<head,items:available.filter(r=>!held(r)),unverified:available.filter(held)}
      }
      case 'read':
        state.reads++
        return {items:input.ids.map(id=>({...rows.get(id),ciphertext:state.tamper?encode(seed(33)):blobs.get(id)}))}
      case 'start':
        state.starts++
        root=input.root
        stage=[]
        return {transfer:input.transfer,cursor:0,done:false,head}
      case 'part':{
        state.parts++
        const values=input.write??input.delete!,mode=input.write?'write':'delete'
        const pairs=values.map(s=>input.write?[recordID(s),storedBytes(s)]:[s,0])
        expect(hash(['zweb.drive.part/1',input.transfer,mode,input.cursor,pairs,input.next])).toBe(root!)
        root=input.next
        expect(input.cursor).toBe(stage.length)
        stage.push(...values)
        if(root===null){
          for(const value of stage)save(value,mode==='delete')
          if(state.loseReply){state.loseReply=false;throw new ProviderUnavailable()}
        }
        return {transfer:input.transfer,cursor:stage.length,done:root===null,head}
      }
      case 'cancel':return {cancelled:true}
      default:throw Error(action)
    }
  }
  return Object.assign(state,{save,call})
}

function setup(count=2){
  const host=peer(7),first=peer(8),second=peer(9)
  const peers=[first,second]
  const remote=(origin:string)=>peers.find(node=>node.service.origin===origin)!
  const history=new Map<string,Snapshot>()
  const queue=new Map<string,{service:Service,authority:Authority}>()
  const initial=genesis(identity,seed(1),devices,peers.slice(0,count).map(p=>p.service))
  let authority=initial
  const confirms:string[]=[]
  const wallet:Wallet={
    name:'Local test',did,get authority(){return authority},seed:seed(3),files:keys,locked:false,
    async confirm(reason){confirms.push(reason)},
    async update(next){verifyAuthority(next,authority);authority=next},
    async rotate(){throw Error('Unexpected rotation')},
    lock(){this.seed.fill(0)}
  }
  const local=async(_wallet:Wallet,action:string,input:Input)=>host.call(action,input)
  const io={
    localScope:()=>host.scope,local:local as unknown as Io['local'],ingest:local as unknown as Io['ingest'],
    async importDeleted(_wallet,rows){for(const row of rows)host.save(row.id,true)},
    async info(origin:string){
      const node=remote(origin)
      if(node.offline)throw new ProviderUnavailable()
      return node.scope
    },
    invoke:(async(service:Service,a:Authority,_seed:Uint8Array,action:string,input:Input)=>{
      return remote(service.origin).call(action,input,a)
    }) as unknown as Io['invoke'],
    async catchup(service:Service){return remote(service.origin).extension!},
    async previous(_did,service){return history.get(service.origin)},
    async remember(_did,service,snapshot){
      checkHistory(snapshot,history.get(service.origin))
      history.set(service.origin,snapshot)
    },
    async withdrawals(){return [...queue.values()]},
    async queueWithdrawal(_did,service,authority){queue.set(service.origin,{service,authority})},
    async clearWithdrawal(_did,service){queue.delete(service.origin)}
  } as Io
  return {host,first,second,history,queue,confirms,initial,wallet,driver:new Replication(wallet,io)}
}
async function file(size=86){
  const key=await crypto.subtle.importKey('raw',keys,'AES-GCM',false,['encrypt'])
  return sealFile(key,did,new File([new Uint8Array(size)],'source'))
}

test('offline local data replicates once across two providers, with bounded parts and recovery after a lost acknowledgment',async()=>{
  const {driver,host,first,second,history,confirms}=setup()
  for(const value of await file(5*1024*1024))host.save(value)
  first.offline=true
  second.loseReply=true
  expect(await driver.sync()).toContain('Pending:')
  expect(second.blobs).toEqual(host.blobs)
  expect(second.parts).toBeGreaterThan(1)
  expect(first.blobs.size).toBe(0)
  first.offline=false
  await Promise.all([driver.sync(),driver.sync()])
  expect(first.blobs).toEqual(host.blobs)
  expect(first.starts).toBe(1)
  expect(second.starts).toBe(1)
  expect(history.size).toBe(2)
  expect(first.cursors.at(-1)).toBe(history.get(first.service.origin)!.head)
  expect(second.cursors.at(-1)).toBe(history.get(second.service.origin)!.head)
  expect(driver.current()).toMatchObject({verified:2,pending:false,policyOnly:false})
  await driver.syncPolicy()
  expect(driver.current().policyOnly).toBe(true)
  expect(confirms).toHaveLength(0)
})

test('a newly paired device authenticates complete encrypted roots before copying upstream records to another node',async()=>{
  const {driver,host,first,second}=setup()
  for(const value of await file(2*1024*1024))first.save(value)
  expect(await driver.sync()).toBe('Verified 2 providers.')
  expect(host.blobs).toEqual(first.blobs)
  expect(second.blobs).toEqual(first.blobs)
  first.save(encode(new Uint8Array(128).fill(1)))
  await expect(driver.sync()).rejects.toThrow(/outside the authenticated/)
  expect(host.blobs).toEqual(second.blobs)
})

test('unresolved deletion is visible without erasure; verified intent propagates to stale replicas',async()=>{
  const {driver,host,first,second}=setup()
  const [value]=await file()
  host.save(value)
  await driver.sync()
  first.save(recordID(value),true)
  first.unverified=true
  expect(await driver.sync()).toContain('unresolved deletion')
  expect(host.blobs.size).toBe(1)
  expect(second.blobs.size).toBe(1)
  first.unverified=false
  await driver.sync()
  expect(host.blobs.size).toBe(0)
  expect(second.blobs.size).toBe(0)
})

test('a historical writer requires distinct consent bound to the exact authenticated selection',async()=>{
  const {driver,host,first,second,confirms}=setup()
  for(const value of await file(650000))first.save(value)
  first.unknownWriter=true
  expect(await driver.sync()).toContain('historical files')
  expect(host.blobs.size).toBe(0)
  expect(second.starts).toBe(0)
  const initial=driver.pendingImport()!
  expect(initial.files).toEqual([{name:'source',size:650000,sha256:'sha256:'+Bun.SHA256.hash(new Uint8Array(650000),'hex')}])
  expect(initial.providers).toEqual([first.scope.origin])
  await expect(driver.approveImport('wrong')).rejects.toThrow(/selection changed/)
  expect(confirms).toHaveLength(0)
  for(const value of await file(91))first.save(value)
  await expect(driver.approveImport(initial.digest)).rejects.toThrow(/selection changed/)
  expect(host.blobs.size).toBe(0)
  await driver.sync()
  const review=driver.pendingImport()!
  expect(review.files).toHaveLength(2)
  expect(review.digest).not.toBe(initial.digest)
  expect(await driver.approveImport(review.digest)).toBe('Verified 2 providers.')
  expect(confirms.at(-1)).toContain(review.digest)
  expect(host.blobs).toEqual(first.blobs)
  expect(second.blobs).toEqual(first.blobs)
  expect(driver.pendingImport()).toBeUndefined()
  await expect(driver.approveImport(review.digest)).rejects.toThrow(/selection changed/)
})

test('a reader cannot adopt a historical file, and a file from a current writer supersedes that prompt',async()=>{
  const {driver,host,first,second,wallet,initial,confirms}=setup()
  const reader={key:deviceKey(wallet.seed),rights:['read'] as ['read']}
  await wallet.update(advance(initial,wallet.seed,{devices:[reader,admin(deviceKey(seed(12)))]}))
  const [value]=await file()
  first.save(value)
  first.unknownWriter=true
  expect(await driver.sync()).toContain('historical files')
  await expect(driver.approveImport(driver.pendingImport()!.digest)).rejects.toThrow(/administrator/)
  expect(confirms).toHaveLength(0)
  expect(host.blobs.size).toBe(0)
  second.save(value)
  expect(await driver.sync()).toBe('Verified 2 providers.')
  expect(host.blobs.get(recordID(value))).toBe(value)
  expect(driver.pendingImport()).toBeUndefined()
})

test('resuming the cursor never accepts a cached receipt altered on disk',async()=>{
  const {driver,host,first,history}=setup(1)
  for(const value of await file())host.save(value)
  await driver.sync()
  const receipt=history.get(first.service.origin)!.items[0].receipt
  receipt.signature=receipt.signature.replace(/^./,s=>s==='a'?'b':'a')
  await expect(driver.sync()).rejects.toThrow(/signature/)
  expect(first.starts).toBe(1)
})

test('an offline replica is retired only after full readback, then receives its own final policy and no later one',async()=>{
  const {driver,first,second,wallet,queue,confirms}=setup(1)
  for(const value of await file())first.save(value)
  await driver.sync()
  first.offline=true
  second.tamper=true
  await expect(driver.configure([second.service])).rejects.toThrow(/signed inventory/)
  expect(wallet.authority.events.at(-1)!.body.services).toEqual([first.service,second.service])
  expect(queue.size).toBe(0)
  second.tamper=false
  const status=await driver.configure([second.service])
  expect(status).toContain('has not acknowledged removal')
  expect(queue.size).toBe(1)
  expect(second.blobs).toEqual(first.blobs)
  const withdrawal=wallet.authority
  await wallet.update(advance(withdrawal,wallet.seed,{devices:[...devices,admin(deviceKey(seed(26)))]}))
  first.offline=false
  expect(await driver.sync()).toBe('Verified 1 provider.')
  expect(first.policies.at(-1)).toEqual(withdrawal)
  expect(second.policies.at(-1)).toEqual(wallet.authority)
  expect(queue.size).toBe(0)
  expect(confirms).toHaveLength(2)
})

test('a denied provider cannot block a working peer and a first rejected provider can be removed',async()=>{
  const {driver,host,first,second}=setup()
  first.denied=true
  for(const value of await file())host.save(value)
  expect(await driver.sync()).toContain('denied access')
  expect(second.blobs).toEqual(host.blobs)
  expect(await driver.configure([second.service])).toContain('not acknowledged')
  const fresh=setup(0)
  fresh.first.denied=true
  expect(await fresh.driver.configure([fresh.first.service])).toContain('denied access')
  expect(await fresh.driver.configure([])).toContain('Saved on this device.')
  expect(fresh.wallet.authority.events.at(-1)!.body.services).toHaveLength(0)
})

test('catch-up on a device without any providers adopts only a trusted signed extension',async()=>{
  const {driver,first,wallet,initial,confirms}=setup(0)
  expect(await driver.sync()).toBe('Saved on this device.')
  const wrong={...first.service,pin:'sha256:'+'b'.repeat(64)}
  await expect(driver.acquire(wrong)).rejects.toThrow(/signing key/)
  expect(confirms).toHaveLength(0)
  first.extension=advance(initial,wallet.seed,{services:[]})
  await expect(driver.acquire(first.service)).rejects.toThrow(/authorize/)
  expect(wallet.authority).toBe(initial)
  first.extension=advance(initial,wallet.seed,{services:[first.service]})
  expect(await driver.acquire(first.service)).toBe('Verified 1 provider.')
  expect(wallet.authority).toEqual(first.extension)
})

test('conflicting signed replies stop all transfers; locked wallets cannot issue another request',async()=>{
  const {driver,first,second,wallet,initial}=setup()
  first.extension=advance(initial,wallet.seed,{devices:[...devices,admin(deviceKey(seed(21)))]})
  second.extension=advance(initial,wallet.seed,{devices:[...devices,admin(deviceKey(seed(22)))]})
  await expect(driver.sync()).rejects.toThrow(/conflicting/)
  expect(wallet.authority).toBe(initial)
  expect(first.starts+second.starts).toBe(0)
  wallet.lock()
  await expect(driver.syncPolicy()).rejects.toThrow(/Unlock/)
  expect(first.policies.length).toBe(1)
})
