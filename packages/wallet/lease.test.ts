import {expect,test} from 'bun:test'
import {fixtureSigner,verifyFixtureSignature} from '../../scripts/fixture-signature.ts'
import {fingerprint} from '../dwn/index.ts'
import {create} from '../identity/index.ts'
import {hash} from '../kernel/index.ts'
import {admin,advance,decode,deviceKey,encode,genesis,type Authority} from './authority.ts'
import {leaseClient} from './lease.ts'

const seed=(n:number)=>new Uint8Array(32).fill(n)
const bundle=create(seed(1),seed(2)),device=seed(3),reader=seed(4)
const publicKeyJwk={kty:'AKP',alg:'ML-DSA-65',pub:fixtureSigner(seed(5)).publicKey} as const
const origin='https://storage.example',pin=fingerprint(publicKeyJwk),service={origin,pin}
const authority=genesis(bundle,seed(1),[admin(deviceKey(device)),{key:deviceKey(reader),rights:['read']}],[service])
const plan={bytes:104857600,days:30,amount:'3000',pool:'ironwood',confirmations:10} as const
const day=86400000,now=Date.now(),iso=(offset:number)=>new Date(now+offset).toISOString()
const grant={plan,cycles:2,expiresAt:iso(90*day),renewUrl:origin+'/api/lease/renew',token:encode(seed(6))}
const status={storageMode:'hosted' as const,plan,usedBytes:0,quotaBytes:0,freeBytes:0,active:false,expiresAt:null,
  order:null,expiredOrder:null,renewal:null,lastReceipt:null}
const id='c14c36d3-88e9-4096-8acc-b6582c8cb773',transaction='a'.repeat(64)
const resource={url:origin+'/api/lease/pay/'+id,description:'DWN storage lease',mimeType:'application/json'}
const accepted={network:'zcash:mainnet',asset:'ZEC',scheme:'exact-zec',amount:plan.amount,maxTimeoutSeconds:900,
  payTo:'u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0',
  extra:{lease:plan,dcxNonce:'9'.repeat(64),minHeight:3800000,confirmations:plan.confirmations}}
const required={x402Version:2,resource,accepts:[accepted] as [typeof accepted]}
const order={id,status:'open' as const,expiresAt:iso(900000),required}
type Envelope={authority:Authority,device:string,at:number,nonce:string,signature:string,body:Record<string,unknown>}
type Call={action:string,envelope:Envelope}

// Keep every request in memory. Assert outside fetch so the transport cannot
// convert a failed assertion into an expected provider-unavailable error.
async function scenario(run:(state:{
  wallet:{did:string,authority:Authority,seed:Uint8Array,locked:boolean,confirm:(reason:string)=>Promise<void>},
  approvals:string[],calls:Call[],replies:Response[]
})=>Promise<void>,key=publicKeyJwk){
  const original=globalThis.fetch,approvals:string[]=[],calls:Call[]=[],replies:Response[]=[]
  const wallet={did:bundle.did,authority,seed:device,locked:false,async confirm(reason:string){approvals.push(reason)}}
  const requests:{url:string,options:RequestInit}[]=[]
  try{
    globalThis.fetch=Object.assign(async(url:unknown,options:RequestInit={})=>{
      requests.push({url:String(url),options})
      if(url===origin+'/api/edge/info')return Response.json({origin,publicKeyJwk:key})
      const action=String(url).slice((origin+'/api/edge/').length)
      calls.push({action,envelope:JSON.parse(String(options.body))})
      return replies.shift()??Response.json({},{status:500})
    },original)
    await run({wallet,approvals,calls,replies})
  }finally{globalThis.fetch=original}
  expect(replies).toHaveLength(0)
  for(const {url,options} of requests){
    expect(url.startsWith(origin+'/api/edge/')).toBeTrue()
    expect(options).toMatchObject({method:'POST',credentials:'omit',mode:'cors',cache:'no-store',
      redirect:'error',referrerPolicy:'no-referrer'})
    expect(options.headers).toEqual({'Content-Type':'application/json'})
    if(url.endsWith('/info'))expect(options.body).toBe('{}')
  }
  const nonces=new Set<string>()
  for(const {action,envelope} of calls){
    const {device:key,at,nonce,signature,body}=envelope
    expect(Object.keys(envelope).sort()).toEqual(['at','authority','body','device','nonce','signature'])
    expect(envelope.authority).toEqual(authority)
    expect(key).toBe(deviceKey(device))
    expect(Math.abs(Date.now()-at)).toBeLessThan(120000)
    expect(decode(nonce,32)).toHaveLength(32)
    expect(nonces.has(nonce)).toBeFalse()
    nonces.add(nonce)
    const event=authority.events[0]
    const signed=['zweb.dwn.request/1',bundle.did,event.body.head,hash(event),key,origin,pin,action,at,nonce,hash(body)]
    expect(verifyFixtureSignature(key,signed,signature)).toBeTrue()
  }
}

test('portable lease commands bind provider, DID, policy, action and body with one approval per change',async()=>{
  await scenario(async({wallet,approvals,calls,replies})=>{
    const client=leaseClient(wallet,service)
    replies.push(Response.json(status),Response.json(grant),Response.json({revoked:true}),Response.json({order}))
    expect(await client.status()).toMatchObject({storageMode:'hosted',quotaBytes:0})
    expect(approvals).toHaveLength(0)
    expect(await client.grant(plan,2)).toEqual(grant)
    expect(await client.revoke()).toEqual({revoked:true})
    expect(await client.order(plan)).toEqual({order})
    expect(approvals).toHaveLength(3)
    expect(calls.map(c=>[c.action,c.envelope.body])).toEqual([
      ['lease/status',{}],['lease/grant',{plan,cycles:2}],['lease/revoke',{}],['lease/order',{plan}]
    ])
  })
})

test('no private lease request follows a pin change, insufficient rights or a policy change during approval',async()=>{
  await scenario(async({wallet,calls})=>{
    await expect(leaseClient(wallet,service).status()).rejects.toThrow()
    expect(calls).toHaveLength(0)
  },{...publicKeyJwk,pub:fixtureSigner(seed(7)).publicKey})
  await scenario(async({wallet,approvals,calls})=>{
    await expect(leaseClient({...wallet,seed:reader},service).grant(plan,2)).rejects.toThrow()
    expect(approvals).toHaveLength(0)
    wallet.confirm=async()=>{wallet.authority=advance(authority,device,{services:[]})}
    await expect(leaseClient(wallet,service).order(plan)).rejects.toThrow()
    expect(wallet.authority.events).toHaveLength(2)
    expect(calls).toHaveLength(0)
  })
})

test('reject renewal grants for a different service, period count or amount',async()=>{
  await scenario(async({wallet,calls,replies})=>{
    const client=leaseClient(wallet,service)
    for(const change of [{renewUrl:'https://other.example/api/lease/renew'},{cycles:3},{plan:{...plan,amount:'3100'}}]){
      replies.push(Response.json({...grant,...change}))
      await expect(client.grant(plan,2)).rejects.toThrow()
    }
    expect(calls.map(c=>c.action)).toEqual(Array(3).fill('lease/grant'))
  })
})

test('an x402 challenge cannot replace the receiver and pending settlement uses the original transaction',async()=>{
  await scenario(async({wallet,calls,replies,approvals})=>{
    const client=leaseClient(wallet,service)
    const payTo='u1nztelxna9h7w0vtpd2xjhxt4lpu8s9cmdl8n8vcr7actf2ny45nd07cy8cyuhuvw3axcp545y0ktq9cezuzx84jyhex8dk4tdvwhu4dl'
    replies.push(Response.json({...required,accepts:[{...accepted,payTo}]},{status:402}))
    await expect(client.pay(order,plan,transaction)).rejects.toThrow()
    expect(calls.map(c=>c.envelope.body)).toEqual([{id}])
    expect(approvals).toHaveLength(0)
    replies.push(Response.json(required,{status:402}),Response.json({status:'pending'},{status:202}))
    expect(await client.pay(order,plan,transaction)).toEqual({status:'pending'})
    expect(approvals).toHaveLength(1)
    expect(calls.map(c=>c.action)).toEqual(Array(3).fill('lease/pay'))
    expect(calls[2].envelope.body).toEqual({id,payment:{x402Version:2,resource,accepted,payload:{transaction}}})
  })
})

test('an expired invoice reconciles once and polls the same transaction until a matching receipt arrives',async()=>{
  await scenario(async({wallet,calls,replies,approvals})=>{
    const client=leaseClient(wallet,service)
    const expired={...order,expiresAt:iso(-1000)}
    const pending={...expired,status:'pending' as const,transaction}
    const receipt={invoice:id,transaction,network:'zcash:mainnet',success:true,bytes:plan.bytes,amount:plan.amount,
      startsAt:iso(0),expiresAt:iso(day*plan.days),blockHash:'b'.repeat(64),confirmations:10,height:3800001}
    replies.push(Response.json({order:pending}),Response.json({status:'paid',receipt:{...receipt,transaction:'c'.repeat(64)}}),
      Response.json({status:'paid',receipt}))
    await expect(client.pay(expired,plan,transaction)).rejects.toThrow()
    expect(await client.pay(pending,plan,transaction)).toEqual({status:'paid',receipt})
    expect(approvals).toHaveLength(1)
    expect(calls.map(c=>[c.action,c.envelope.body])).toEqual([
      ['lease/correct',{id,transaction}],['lease/pay',{id}],['lease/pay',{id}]
    ])
  })
})

test('display the payment address only after a matching x402 challenge from the selected provider',async()=>{
  await scenario(async({wallet,replies,approvals,calls})=>{
    const client=leaseClient(wallet,service)
    const invoice=Response.json({...status,order})
    for(const changed of [
      {...required,resource:{...resource,url:'https://other.example/api/lease/pay/'+id}},
      {...required,accepts:[{...accepted,amount:'4000'}]},
      {...required,accepts:[{...accepted,network:'zcash:testnet'}]}
    ]){
      replies.push(invoice.clone(),Response.json(changed,{status:402}))
      await expect(client.status()).rejects.toThrow()
    }
    replies.push(invoice,Response.json(required,{status:402}))
    expect(await client.status()).toEqual({...status,order})
    expect(approvals).toHaveLength(0)
    expect(calls.every(c=>c.action==='lease/status'||c.action==='lease/pay'&&!c.envelope.body.payment)).toBeTrue()
  })
})
