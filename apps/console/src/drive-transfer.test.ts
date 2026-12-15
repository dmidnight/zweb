import {test,expect} from 'bun:test'
import {fingerprint,recordID,type Scope} from '../../../packages/dwn/index.ts'
import {chunkBytes,openManifest,storedBytes} from '../../../packages/dwn/drive.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {prepareDelete,prepareUpload,retryableTransferError} from './drive-transfer'

const scope:Scope={
  account:'wallet',origin:'https://storage.example',
  publicKeyJwk:{kty:'AKP',alg:'ML-DSA-65',pub:Buffer.alloc(1952,7).toString('base64url')}
}
const key=()=>crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
const ids=(n:number)=>Array.from({length:n},(_,i)=>hash(i))
const start='/api/dwn/transfer/start'
const part='/api/dwn/transfer/part'
const cancel='/api/dwn/transfer/cancel'
const progress=(_message:string)=>{}
type Body=Record<string,unknown>
function node(hook?:(path:string,input:Body)=>Promise<void>) {
  const approvals:Body[]=[],calls:{path:string,body:Body}[]=[]
  const ceremony=async(kind:string,body:Body={})=>{
    approvals.push({kind,...body})
    return {approvalId:'approved'}
  }
  const api=async(path:string,body:Body={})=>{
    calls.push({path,body})
    await hook?.(path,body)
    const done=path===part&&body.next===null
    const cursor=path===part?Number(body.cursor)+((body.write??body.delete) as string[]).length:0
    return {transfer:body.transfer,cursor,done,head:103+(done?cursor:0)}
  }
  return {approvals,calls,api,ceremony}
}

test('one approval commits to every bounded part, including files split across requests',async()=>{
  const wallet=await key(),server=node()
  const files=Array.from({length:255},(_,i)=>({file:new File([],i+'.txt'),path:'personal/'+i+'.txt'}))
  files.push({file:new File([new Uint8Array(chunkBytes*18+7)],'large'),path:'personal/large'})
  const t=await prepareUpload(wallet,scope,files,progress,new AbortController().signal,server)
  expect(server.approvals).toHaveLength(0)
  expect(server.calls).toHaveLength(0)
  await Promise.all([t.send(),t.send()])
  const [first,...parts]=server.calls
  expect(first.path).toBe(start)
  expect(first.body.transfer).toMatch(/^[\w-]{43}$/)
  expect(parts.map(p=>p.body.cursor)).toEqual([0,256,272])
  expect(parts.map(p=>p.path)).toEqual([part,part,part])
  const records=parts.flatMap(p=>p.body.write as string[])
  expect(records.map(recordID)).toEqual(t.ids)
  const meta=await openManifest(wallet,scope.account,t.ids.at(-1)!,records.at(-1)!)
  expect(meta.path).toBe('personal/large')
  expect(meta.chunks).toEqual(t.ids.slice(255,-1))
  let root:string|null=null
  const transfer=first.body.transfer
  for(const {body} of parts.reverse()) {
    const data=body.write as string[]
    expect(data.length).toBeLessThanOrEqual(256)
    expect(data.reduce((total,ct)=>total+storedBytes(ct),0)).toBeLessThanOrEqual(8*1024*1024)
    expect(body).toEqual({transfer,cursor:body.cursor,next:root,write:data})
    root=hash(['zweb.drive.part/1',transfer,'write',body.cursor,data.map(ct=>[recordID(ct),storedBytes(ct)]),root])
  }
  const input={transfer,mode:'write',root,count:records.length,provider:fingerprint(scope.publicKeyJwk),
    bytes:records.reduce((total,ct)=>total+storedBytes(ct),0)}
  expect(first.body).toEqual({...input,approvalId:'approved'})
  expect(server.approvals).toEqual([{kind:'approve',digest:hash(['web5.command.v1',start,input])}])
  expect(JSON.stringify(server.calls)).not.toContain('personal/')
},15000)

test('lost start, intermediate and final acknowledgments reuse exact approval and bytes',async()=>{
  const lost=new Set<unknown>([undefined,0,256])
  const server=node(async(_,body)=>{
    if(lost.delete(body.cursor))throw new TypeError('Network offline')
  })
  const files=Array.from({length:257},(_,i)=>({file:new File([String(i)],String(i)),path:String(i)}))
  const t=await prepareUpload(await key(),scope,files,progress,new AbortController().signal,server)
  for(let attempt=0;attempt<3;attempt++)
    expect(await t.send().then(()=>false,retryableTransferError)).toBe(true)
  await t.send()
  await t.send() // retry only receipt sync after the server already finished
  await t.cancel()
  expect(server.approvals).toHaveLength(1)
  expect(server.calls.map(c=>c.body.cursor)).toEqual([undefined,undefined,0,0,256,256])
  for(let i=0;i<6;i+=2)expect(server.calls[i]).toEqual(server.calls[i+1])
})

test('delete splits rows at 256, authorizes zero bytes and rejects duplicates',async()=>{
  const server=node(),all=ids(513),signal=new AbortController().signal
  await expect(prepareDelete(scope,[all[0],all[0]],progress,signal,server)).rejects.toThrow()
  const t=await prepareDelete(scope,all,progress,signal,server)
  await t.send()
  const [first,...parts]=server.calls
  expect(server.approvals).toHaveLength(1)
  expect(first.body).toMatchObject({bytes:0,count:513,mode:'delete'})
  expect(parts.map(p=>p.body.cursor)).toEqual([0,256,512])
  expect(parts.flatMap(p=>p.body.delete)).toEqual(all)
  let root:string|null=null
  for(const {body} of parts.reverse()) {
    expect(body.next).toBe(root)
    const pairs=(body.delete as string[]).map(id=>[id,0])
    root=hash(['zweb.drive.part/1',first.body.transfer,'delete',body.cursor,pairs,root])
  }
  expect(first.body.root).toBe(root)
})

test('local transfer binds one wallet consent to the full plan and omits hosted approval IDs',async()=>{
  const digests:string[]=[],server=node(),signal=new AbortController().signal
  const local={
    confirm:async (digest:string)=>{digests.push(digest)},
    send:async (action:string,body:Body)=>server.api('/api/dwn/transfer/'+action,body)
  }
  const file=new File(['private'],'secret')
  const didScope={...scope,account:'did:zweb:solo:test'}
  await expect(prepareDelete(didScope,ids(1),progress,signal,server)).rejects.toThrow('unlocked local wallet')
  const write=await prepareUpload(await key(),didScope,[{file,path:'secret'}],progress,signal,local)
  await Promise.all([write.send(),write.send()])
  const remove=await prepareDelete(didScope,ids(513),progress,signal,local)
  await remove.send()
  const plans=server.calls.filter(c=>c.path===start)
  expect(plans).toHaveLength(2)
  expect(digests).toEqual(plans.map(({body})=>hash(['zweb.local.transfer/1',didScope.account,body])))
  expect(server.calls.map(c=>c.path)).toEqual([start,part,start,part,part,part])
  expect(JSON.stringify(server.calls)).not.toContain('approvalId')
  expect(JSON.stringify(server.calls)).not.toContain('secret')
  expect(server.approvals).toHaveLength(0)
  const canceled=await prepareDelete(scope,ids(1),progress,signal,{...local,confirm:async()=>{throw Error('Declined')}})
  await expect(canceled.send()).rejects.toThrow('Declined')
  expect(server.calls).toHaveLength(6)
})

test('abort during encryption or passkey approval sends no request to storage',async()=>{
  const pending=Promise.withResolvers<{approvalId:string}>()
  const server=node(),signal=new AbortController()
  const file=new File([new Uint8Array(chunkBytes*2)],'file')
  await expect(prepareUpload(await key(),scope,[{file,path:'file'}],()=>signal.abort(),signal.signal,server))
    .rejects.toMatchObject({name:'AbortError'})
  expect(server.approvals).toHaveLength(0)
  const t=await prepareDelete(scope,ids(2),progress,new AbortController().signal,
    {...server,ceremony:()=>pending.promise})
  const sending=t.send()
  await t.cancel()
  pending.resolve({approvalId:'late'})
  await expect(sending).rejects.toMatchObject({name:'AbortError'})
  expect(server.calls).toHaveLength(0)
})

test('abort during start or part waits for staging then cleans up without starting another part',async()=>{
  for(const stopAt of [start,part]) {
    const blocked=Promise.withResolvers<void>(),waiting=Promise.withResolvers<void>()
    const server=node(async path=>{
      if(path===stopAt){waiting.resolve();await blocked.promise}
    })
    const signal=new AbortController()
    const t=await prepareDelete(scope,ids(513),progress,signal.signal,server)
    const sending=t.send()
    await waiting.promise
    signal.abort()
    const stopping=t.cancel()
    expect(server.calls.at(-1)?.path).toBe(stopAt)
    blocked.resolve()
    await stopping
    await expect(sending).rejects.toMatchObject({name:'AbortError'})
    await expect(t.send()).rejects.toMatchObject({name:'AbortError'})
    const transfer=server.calls[0].body.transfer
    expect(server.calls.map(c=>c.path)).toEqual(stopAt===start?[start,cancel]:[start,part,cancel])
    expect(server.calls.at(-1)?.body).toEqual({transfer})
  }
})

test('permanent denials and bad acknowledgments stop the transfer',async()=>{
  const signal=new AbortController().signal
  const quota=node(async()=>{throw Object.assign(Error('Storage quota exceeded'),{status:413})})
  const denied=await prepareDelete(scope,ids(2),progress,signal,quota)
  expect(await denied.send().then(()=>true,retryableTransferError)).toBe(false)
  await denied.cancel()
  expect(quota.calls.map(c=>c.path)).toEqual([start])
  for(const changed of [{transfer:'other'},{done:true},{cursor:1},{head:999}]) {
    const server=node()
    const t=await prepareDelete(scope,ids(257),progress,signal,{
      ...server,async api(path:string,body:Body={}) {
        const ack=await server.api(path,body)
        return path===part?{...ack,...changed}:ack
      }
    })
    await expect(t.send()).rejects.toThrow('did not confirm')
    await t.cancel()
    expect(server.calls.map(c=>c.path)).toEqual([start,part,cancel])
  }
})
