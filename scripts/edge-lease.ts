// Portable capacity acceptance. The only settlement source in this test is
// the synthetic RPC and receiver fixture. No spending software is invoked.
import assert from 'node:assert/strict'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Response as Reply} from 'playwright'
import {fingerprint} from '../packages/dwn/index.ts'
import {hash} from '../packages/kernel/index.ts'
import {verify,verifyAuthority,type Authority} from '../packages/wallet/authority.ts'
import {info} from '../packages/wallet/provider.ts'
import {launchLocal,type LocalService} from './local.ts'
import {authState,client,device} from './native-test.ts'

type Plan={days:number,amount:string,bytes:number,confirmations:number,pool:string}
type Order={id:string,required:{x402Version:number,resource:{url:string},accepts:{
  payTo:string,amount:string,scheme:string,network:string,asset:string,extra:{lease:Plan}
}[]}}
type Receipt={success:boolean,invoice:string,transaction:string,startsAt:string,expiresAt:string,bytes:number}
type Status={storageMode:string,plan:Plan,freeBytes:number,quotaBytes:number,usedBytes:number,
  active:boolean,order:Order|null,expiresAt:string|null,lastReceipt:Receipt|null,renewal:{remaining:number}|null}
type Envelope={authority:Authority,device:string,nonce:string,at:number,signature:string,body:Record<string,unknown>}
const repo=join(import.meta.dir,'..')
const profile=Bun.argv.includes('--optimized')?'release':'debug'
const binary=join(repo,'backend/target',profile,'web5')
const synthetic=join(repo,'backend/target/debug/examples/zec_fixture')
if(!await Bun.file(synthetic).exists()){
  const result=Bun.spawnSync(['cargo','+1.96.0','build','--locked','--manifest-path','backend/Cargo.toml','--example','zec_fixture'],
    {cwd:repo,stdout:'inherit',stderr:'inherit'})
  assert(result.success,'Cannot start the isolated wire fixture.')
}
const dir=await mkdtemp(join(tmpdir(),'zw-el-'))
const fixture=Bun.spawn([synthetic],{cwd:dir,env:{PATH:Bun.env.PATH},stdin:'ignore',stdout:'pipe',stderr:'inherit'})
let app:Awaited<ReturnType<typeof client>>|undefined
let browser:Browser|undefined
let node:LocalService|undefined
try{
  const rpc=new TextDecoder().decode((await fixture.stdout.getReader().read()).value).trim()
  assert.match(rpc,/^http:\/\/127\.0\.0\.1:\d+$/)
  const start=(port=0)=>launchLocal({binary,port,build:false,reuse:false,dataDir:join(dir,'provider'),
    env:{PATH:Bun.env.PATH,HOME:dir,TMPDIR:dir,ZWEB_STORAGE_MODE:'hosted',
      WEB5_ZEBRA_RPC_URL:rpc,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock'),
      WEB5_ZEC_ZATS:'10000',ZWEB_LEASE_ZATS:'10000',ZWEB_LEASE_DAYS:'30',ZWEB_LEASE_POOL:'ironwood'}})
  node=await start()
  assert(node.owned)
  app=await client()
  const provider=node.url,origin=app.url,edge=provider+'/api/edge/',base=edge+'lease/'
  assert.notEqual(origin,provider)
  const pin=fingerprint((await info(provider)).publicKeyJwk)
  browser=await chromium.launch()
  const page=await device(browser,origin)
  const name='offline-'+crypto.randomUUID()
  const sensitive=[name],errors=new Set<string>()
  page.on('pageerror',()=>errors.add('Unexpected browser error.'))
  // Chromium sometimes discards a streamed response before the debugger
  // can read its body. Observe a clone in this disposable page, leaving
  // the actual requests, CORS checks and application's stream untouched.
  await page.addInitScript(prefix=>{
    const copies=new Map<string,Promise<string>>()
    Object.defineProperty(window,'leaseReplies',{value:copies})
    const host:Window=window
    const send=host.fetch.bind(host)
    host.fetch=async (input,options)=>{
      const response=await send(input,options)
      if(response.url.startsWith(prefix)&&typeof options?.body==='string'){
        const {nonce}=JSON.parse(options.body)
        copies.set(nonce,response.clone().text())
      }
      return response
    }
  },base)
  type Observed=Window & typeof globalThis & {leaseReplies:Map<string,Promise<string>>}
  async function result<T>(response:Reply):Promise<T>{
    const {nonce}=response.request().postDataJSON() as Envelope
    const found=await page.waitForFunction(id=>(window as Observed).leaseReplies.get(id),nonce)
    try{return JSON.parse((await found.jsonValue())!) as T}
    finally{await found.dispose()}
  }
  await page.context().addCookies([{url:provider,name:'ambient',value:crypto.randomUUID()}])
  await page.context().route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url())
    if(url.origin===origin&&req.method()==='GET'&&!url.search&&
       (['/','/mark.svg','/manifest.webmanifest','/wallet-worker.js','/favicon.ico'].includes(url.pathname)||url.pathname.startsWith('/assets/')))
      return route.continue()
    const headers=await req.allHeaders()
    if(url.origin!==provider||req.method()!=='POST'||url.search||
       !/^\/api\/edge\/(info|policy|start|part|read|list|cancel|lease\/(status|grant|order|revoke|correct|pay))$/.test(url.pathname)||
       headers.cookie||headers.authorization||headers['payment-signature']||headers['x-web5-user']||
       sensitive.some(value=>req.postDataBuffer()?.includes(value))){
      errors.add('Unexpected route or ambient, grant or private data sent to provider.')
      return route.abort()
    }
    return route.continue()
  })
  const click=(button:string)=>page.getByRole('button',{name:button,exact:true}).click()
  const field=(label:string)=>page.getByLabel(label,{exact:true})
  const visit=(link:string)=>page.getByRole('link',{name:link,exact:true}).click()
  await page.goto(origin)
  await field('Display name').fill(name)
  await click('Create wallet')
  const did=await page.locator('code[aria-label="Wallet DID"]').innerText()
  assert.match(did,/^did:zweb:solo:/)
  assert.equal(authState(page).creates,1)

  const seen=new Set<string>()
  async function signed(response:Reply,code=200){
    assert.equal(response.status(),code,'Unexpected '+response.url()+' status '+response.status())
    const headers=await response.allHeaders()
    assert(!headers['set-cookie']&&!headers['access-control-allow-credentials'])
    assert(response.url().startsWith(base))
    const action=response.url().slice(edge.length)
    const {authority,device,at,nonce,signature,body}=response.request().postDataJSON() as Envelope
    const {policy,digest}=verifyAuthority(authority)
    assert.equal(policy.did,did)
    assert(policy.devices.some(d=>d.key===device&&d.rights.includes('admin')))
    assert(policy.services.some(s=>s.pin===pin&&s.origin===provider))
    assert(!seen.has(nonce),'A lease command reused its nonce.')
    seen.add(nonce)
    assert(verify(device,['zweb.dwn.request/1',did,policy.head,digest,device,provider,pin,action,at,nonce,hash(body)],signature))
    return body
  }
  const reply=(action:string,code?:number)=>page.waitForResponse(r=>r.url()===base+action&&(code===undefined||r.status()===code))
  async function command(action:string,button:string){
    const before=authState(page).assertions
    const [r]=await Promise.all([reply(action),click(button)])
    await signed(r)
    assert.equal(authState(page).assertions,before+1)
    return r
  }
  async function status(button='Refresh usage'):Promise<Status>{
    // Handle previous commands' automatic refreshes before listening for
    // a new request. A provider response can arrive before React rerenders.
    if(button==='Refresh usage')
      await page.locator('.lease').getByRole('button',{name:button,exact:true}).and(page.locator(':enabled')).waitFor()
    const [r]=await Promise.all([reply('status'),click(button)])
    assert.deepEqual(await signed(r),{})
    const state=await result<Status>(r)
    assert.equal(state.storageMode,'hosted')
    assert.equal(state.freeBytes,0)
    return state
  }
  async function replay(r:Reply){
    const data=r.request().postData()
    assert(data)
    const repeated=await fetch(r.url(),{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},
      body:data,credentials:'omit',redirect:'error',signal:AbortSignal.timeout(10000)})
    assert.equal(repeated.status,409)
    await repeated.arrayBuffer()
  }
  async function grant(){
    await field('Renewal periods').fill('2')
    const r=await command('grant','Authorize agent')
    const auth=await result<{token:string,renewUrl:string,cycles:number,plan:Plan}>(r)
    assert(/^[a-zA-Z0-9_-]{43}$/.test(auth.token))
    sensitive.push(auth.token)
    assert.equal(auth.cycles,2)
    assert.equal(auth.renewUrl,provider+'/api/lease/renew')
    assert.deepEqual(auth.plan,plan)
    await replay(r)
    return (path='renew',payment?:object)=>fetch(provider+'/api/lease/'+path,{
      method:'POST',redirect:'error',credentials:'omit',body:'{}',signal:AbortSignal.timeout(30000),
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+auth.token,
        ...(payment?{'PAYMENT-SIGNATURE':Buffer.from(JSON.stringify(payment)).toString('base64')}:{})}
    })
  }
  function offer({id,required}:Order){
    assert.equal(required.resource.url,provider+'/api/lease/pay/'+id)
    assert.equal(required.x402Version,2)
    assert.equal(required.accepts.length,1)
    const [q]=required.accepts
    assert.equal(q.amount,'10000')
    assert.equal(q.asset,'ZEC')
    assert.equal(q.network,'zcash:mainnet')
    assert.equal(q.scheme,'exact-zec')
    assert.match(q.payTo,/^u1[a-z0-9]{104}$/)
    assert.deepEqual(q.extra.lease,plan)
    return q
  }
  function payment(order:Order,transaction:string){
    return {x402Version:2,resource:order.required.resource,accepted:offer(order),payload:{transaction}}
  }
  function receipt(r:Receipt,order:Order,tx:string){
    assert(r.success)
    assert.equal(r.invoice,order.id)
    assert.equal(r.transaction,tx)
    assert.equal(r.bytes,plan.bytes)
    assert.equal(Date.parse(r.expiresAt)-Date.parse(r.startsAt),plan.days*86400000)
  }

  await visit('Storage providers')
  await field('Provider origin').fill(provider)
  await click('Check provider')
  await page.getByText(pin,{exact:true}).waitFor()
  await field('I verified this fingerprint').check()
  const [denied]=await Promise.all([page.waitForResponse(edge+'policy'),click('Add provider')])
  assert.equal(denied.status(),403)
  await page.getByRole('heading',{name:provider,exact:true}).waitFor()
  const empty=await status('Storage plan'),plan=empty.plan
  assert.equal(empty.quotaBytes,0)
  assert.equal(empty.active,false)
  assert.equal(plan.days,30)
  assert.equal(plan.pool,'ironwood')
  assert.equal(plan.amount,'10000')
  assert(plan.bytes>0&&plan.confirmations>=10)

  // A limited renewal token requests an invoice. It can never spend.
  const agent=await grant()
  const request=await agent()
  assert.equal(request.status,200)
  const {order:first}=await request.json() as {order:Order}
  const challenge=await agent('pay/'+first.id)
  assert.equal(challenge.status,402)
  assert.deepEqual(await challenge.json(),first.required)
  assert.equal((await status()).quotaBytes,0)
  const tx1='ba'.repeat(32),proof=payment(first,tx1)
  const paid=await agent('pay/'+first.id,proof)
  assert.equal(paid.status,200)
  const initial=await paid.json() as {receipt:Receipt}
  receipt(initial.receipt,first,tx1)
  const duplicate=await agent('pay/'+first.id,proof)
  assert.equal(duplicate.status,200)
  assert.deepEqual(await duplicate.json(),initial)
  const active=await status()
  assert.equal(active.renewal?.remaining,1)
  assert.equal(active.quotaBytes,plan.bytes)
  assert.equal(active.expiresAt,initial.receipt.expiresAt)
  assert.equal((await agent()).status,409)
  await command('revoke','Revoke agent')
  assert.equal((await agent()).status,403)

  // The browser can also order and reconcile an invoice with no workspace.
  const order=await command('order','Renew lease')
  const {order:second}=await result<{order:Order}>(order)
  assert.notEqual(first.id,second.id)
  assert.notEqual(offer(first).payTo,offer(second).payTo)
  await replay(order)
  await page.getByText(offer(second).payTo,{exact:true}).waitFor()
  const tx2='bb'.repeat(32),unknown='fe'.repeat(32)
  await field('Zcash transaction ID').fill(unknown)
  const submitting=authState(page).assertions
  const [quote,pending]=await Promise.all([reply('pay',402),reply('pay',202),click('Verify payment')])
  assert.deepEqual(await signed(quote,402),{id:second.id})
  assert.deepEqual(await result(quote),second.required)
  assert.deepEqual(await signed(pending,202),{id:second.id,payment:payment(second,unknown)})
  assert.equal(authState(page).assertions,submitting+1)
  assert.equal((await status()).expiresAt,initial.receipt.expiresAt)
  await field('Zcash transaction ID').fill(tx2)
  const [correct,verified]=await Promise.all([reply('correct'),reply('pay'),click('Verify payment')])
  assert.deepEqual(await signed(correct),{id:second.id,transaction:tx2})
  assert.deepEqual(await signed(verified),{id:second.id})
  assert.equal(authState(page).assertions,submitting+2)
  const final=await result<{receipt:Receipt}>(verified)
  receipt(final.receipt,second,tx2)
  assert.equal(final.receipt.startsAt,initial.receipt.expiresAt)
  await page.locator('.lease details pre').filter({hasText:tx2}).waitFor({state:'attached'})
  await page.getByText('Latest payment receipt',{exact:true}).click()
  assert.deepEqual(JSON.parse(await page.locator('.lease details pre').innerText()),final.receipt)

  // Both the high water mark and renewal period must survive a node restart.
  await click('Lock wallet')
  await node.close()
  node=await start(Number(new URL(provider).port))
  assert(node.owned&&node.url===provider)
  await replay(verified)
  await page.reload()
  await click('Unlock wallet')
  await visit('Storage providers')
  const restored=await status('Storage plan')
  assert.deepEqual(restored.lastReceipt,final.receipt)
  assert.equal(restored.quotaBytes,plan.bytes)
  assert.equal(restored.expiresAt,final.receipt.expiresAt)
  assert.equal(restored.order,null)

  // A provider billing acknowledgement alone is insufficient. Write a real
  // encrypted note and compare provider usage before surrendering access.
  const note='only-local-'+crypto.randomUUID()
  sensitive.push(note)
  const synced=page.locator('p[aria-label="Provider sync"][data-syncing=false]').filter({hasText:'Verified 1 provider.'})
  await visit('Private storage')
  await synced.waitFor()
  await click('New note')
  await field('Title').fill(name)
  await field('Note').fill(note)
  const [written]=await Promise.all([page.waitForResponse(edge+'part'),click('Save note')])
  assert.equal(written.status(),200)
  await synced.waitFor()
  await visit('Storage providers')
  const usage=await status('Storage plan')
  assert(usage.usedBytes>restored.usedBytes&&usage.usedBytes<plan.bytes)
  assert.equal(usage.expiresAt,restored.expiresAt)
  const later=await grant()
  assert.equal((await later()).status,409)
  await click('Remove '+provider)
  const [withdrawal]=await Promise.all([page.waitForResponse(r=>{
    if(r.url()!==edge+'policy')return false
    const {authority}=r.request().postDataJSON() as Envelope
    return authority.events.at(-1)?.body.services.length===0
  }),click('Confirm removal')])
  assert.equal(withdrawal.status(),200)
  assert.equal((await later()).status,403,'A withdrawn DWN must stop accepting an earlier policy’s renewal token.')
  assert.deepEqual([...errors],[])
  console.log('Verified DID-scoped shielded lease ordering, renewal, signed correction, exact expiry, restart, replay protection and withdrawal against temporary local fixtures.')
}finally{
  try{await browser?.close()}finally{
    try{await app?.close()}finally{
      try{await node?.close()}finally{
        fixture.kill()
        await fixture.exited
        await rm(dir,{recursive:true,force:true})
      }
    }
  }
}
