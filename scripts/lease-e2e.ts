// Exercise self-hosting and hosted payments without accessing a Zcash node, spending keys or funds.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type APIResponse,type Browser} from 'playwright'
import {renew} from './renew-lease.ts'
import {fixtureConsent} from './pq-payments.ts'
import {launchLocal,type LocalService} from './local.ts'

type Order={id:string,required:{x402Version:number,resource:{url:string},accepts:{payTo:string,amount:string,network:string,scheme:string}[]}}
type Status={storageMode:'hosted',plan:{days:number,amount:string,bytes:number},renewal:{remaining:number}|null,order:Order|null,quotaBytes:number,freeBytes:number,active:boolean,expiresAt:string|null}
const root=join(import.meta.dir,'..')
const prebuilt=Bun.argv.includes('--prebuilt')
if(!prebuilt){
  const build=Bun.spawnSync(['cargo','+1.96.0','build','--locked','--manifest-path','backend/Cargo.toml','--example','zec_fixture'],
    {cwd:root,stdout:'inherit',stderr:'inherit'})
  assert.ok(build.success,'Failed to build isolated wire fixture')
}
const dir=await mkdtemp(join(tmpdir(),'w5-l-'))
const fixture=Bun.spawn([join(root,'backend/target/debug/examples/zec_fixture')],{
  cwd:dir,env:{PATH:process.env.PATH},stdin:'ignore',stdout:'pipe',stderr:'inherit'
})
let browser:Browser|undefined
let service:LocalService|undefined
try{
  const rpc=new TextDecoder().decode((await fixture.stdout.getReader().read()).value).trim()
  assert.match(rpc,/^http:\/\/127\.0\.0\.1:\d+$/)
  const dist=join(dir,'console')
  const local={dataDir:join(dir,'wallet'),reuse:false,
    env:{PATH:process.env.PATH,HOME:dir,TMPDIR:dir,WEB5_STATIC_DIR:dist}}
  const options={...local,
    env:{...local.env,ZWEB_STORAGE_MODE:'hosted',
      WEB5_ZEBRA_RPC_URL:rpc,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),
      WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock'),WEB5_ZEC_ZATS:'10000',ZWEB_LEASE_ZATS:'10000',
      ZWEB_LEASE_DAYS:'30',ZWEB_LEASE_POOL:'ironwood'}}
  service=await launchLocal({...local,port:0,build:!prebuilt})
  assert.ok(service.owned)
  await cp(join(root,'apps/console/dist'),dist,{recursive:true})
  const {url}=service
  browser=await chromium.launch()
  const page=await browser.newPage()
  page.setDefaultTimeout(12000)
  const errors:string[]=[]
  page.on('pageerror',e=>errors.push(e.name))
  await page.route('**/*',r=>new URL(r.request().url()).origin===url?r.continue():r.abort())
  const cdp=await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  const click=(name:string)=>page.getByRole('button',{name,exact:true}).click()
  const api=(path:string,signature?:string)=>page.request.post(url+'/api/lease/'+path,{
    headers:{Origin:url,...(signature?{'PAYMENT-SIGNATURE':signature}:{})},data:{}})
  async function status():Promise<Status>{
    const res=await api('status')
    assert.equal(res.status(),200)
    const state=await res.json()
    assert.equal(state.storageMode,'hosted')
    return state
  }
  async function checkSelfHosted(){
    await page.getByText('Self-hosted',{exact:true}).waitFor()
    const [refreshed]=await Promise.all([page.waitForResponse('**/api/lease/status'),click('Refresh usage')])
    assert.equal(refreshed.status(),200)
    const owner=await refreshed.json()
    assert.equal(owner.storageMode,'self-hosted')
    assert.equal(owner.usedBytes,0)
    assert.equal(owner.active,false)
    for(const field of ['quotaBytes','freeBytes','expiresAt','plan','order','renewal'])assert.equal(owner[field],null)
    await page.getByText('Available disk space',{exact:true}).waitFor()
    await page.getByText('0 bytes',{exact:true}).waitFor()
    assert.equal(await page.locator('.lease form').count(),0)
    assert.deepEqual(await page.locator('.lease button').allTextContents(),['Refresh usage'])
    assert.equal((await api('order')).status(),409)
    assert.equal((await api('grant')).status(),409)
  }
  function agent(path:string,token:string,signature?:string){
    return fetch(url+'/api/lease/'+path,{method:'POST',redirect:'error',headers:{
      Authorization:'Bearer '+token,'Content-Type':'application/json',...(signature?{'PAYMENT-SIGNATURE':signature}:{})
    },body:'{}'})
  }
  function proof({required}:Order,transaction:string){
    return Buffer.from(JSON.stringify({x402Version:2,resource:required.resource,accepted:required.accepts[0],payload:{transaction}})).toString('base64')
  }
  async function challenge(order:Order){
    const {required,id}=order
    const response=await api('pay/'+id)
    assert.equal(response.status(),402)
    const encoded=response.headers()['payment-required']
    assert.ok(encoded)
    assert.deepEqual(JSON.parse(Buffer.from(encoded,'base64').toString()),required)
    assert.equal(required.x402Version,2)
    assert.equal(required.resource.url,url+'/api/lease/pay/'+id)
    assert.equal(required.accepts.length,1)
    const [term]=required.accepts
    assert.equal(term.scheme,'exact-zec')
    assert.equal(term.network,'zcash:mainnet')
    assert.equal(term.amount,'10000')
    assert.match(term.payTo,/^u1[a-z0-9]{104}$/)
    return term.payTo
  }

  assert.equal((await api('status')).status(),401)
  await page.goto(url+'/workspace/')
  await page.getByLabel('Display name').fill('Lease integration test')
  await click('Create workspace account')
  await page.getByText('No organizations yet').waitFor()
  await page.goto(url+'/workspace/#/lease')
  await checkSelfHosted()
  assert.doesNotMatch(await page.locator('.lease').innerText(),/lease|ZEC|renew|invoice|free allowance|10 MiB/i)
  const {user:{id}}=await (await page.request.post(url+'/api/session',{headers:{Origin:url},data:{}})).json()
  assert.ok(id)
  // Only the operator configuration changes. The same wallet becomes a
  // customer on a hosted node and is offered the configured x402 plan.
  await page.goto('about:blank')
  await service.close()
  service=await launchLocal({...options,port:Number(new URL(url).port),build:false})
  assert.ok(service.owned)
  assert.equal(service.url,url)
  await page.goto(url+'/workspace/#/lease')
  const empty=await status()
  assert.equal(empty.active,false)
  assert.equal(empty.quotaBytes,empty.freeBytes)
  assert.equal(empty.plan.days,30)
  await page.getByLabel('Renewal periods',{exact:true}).fill('2')
  const [grant]=await Promise.all([page.waitForResponse('**/api/lease/grant'),click('Authorize agent')])
  assert.equal(grant.status(),200)
  const authorization=await grant.json()
  const {token}=authorization as {token:string}
  assert.ok(token)
  const renewal=await agent('renew',token)
  assert.equal(renewal.status,200)
  const {order:first}=await renewal.json() as {order:Order}
  const address=await challenge(first)
  const firstTx='ba'.repeat(32)
  const firstPayment=proof(first,firstTx)
  // The renewal client calls the Rust service. Consent, the external wallet
  // and the chain are fixtures. Drop the first committed response.
  let walletCalls=0
  const policy={...authorization,maxFee:'15000'}
  const renewOptions={pq:fixtureConsent(dir),directory:join(dir,'renewal'),wallet:(intent:import('../apps/api/pay-agent.ts').PaymentIntent)=>{
    assert.equal(++walletCalls,1)
    assert.equal(intent.payTo,address)
    assert.equal(intent.amount,'10000')
    return {orchardOnly:true,pool:'ironwood',fee:'10000',transaction:firstTx}
  }}
  await assert.rejects(renew(policy,{...renewOptions,request:async (target,init)=>{
    const response=await fetch(target,init)
    if(init.headers['PAYMENT-SIGNATURE']){
      assert.equal(response.status,200)
      await response.arrayBuffer()
      throw Error('Dropped paid agent response')
    }
    return response
  }}),/Dropped paid agent response/)
  assert.equal((await renew(policy,renewOptions)).status,'paid')
  assert.equal((await renew(policy,renewOptions)).status,'waiting')
  assert.equal(walletCalls,1)
  const paid=await agent('pay/'+first.id,token,firstPayment)
  assert.equal(paid.status,200)
  assert.ok(paid.headers.get('payment-response'))
  assert.equal((await paid.json() as {status:string}).status,'paid')
  const initial=await status()
  assert.ok(initial.active&&initial.expiresAt)
  assert.equal(initial.renewal?.remaining,1)
  assert.equal(initial.quotaBytes,empty.plan.bytes)
  assert.equal((await agent('renew',token)).ok,false,'A renewal agent must wait until the renewal window')
  const duplicate=await api('pay/'+first.id,firstPayment)
  assert.equal(duplicate.status(),200)
  assert.equal(duplicate.headers()['payment-response'],paid.headers.get('payment-response'))
  const changed=structuredClone(first)
  changed.required.accepts[0].amount='10001'
  const wrongTerms=await api('pay/'+first.id,proof(changed,firstTx))
  assert.equal(wrongTerms.status(),422)
  assert.equal(wrongTerms.headers()['payment-response'],undefined)
  const wrongTx=await api('pay/'+first.id,proof(first,'bc'.repeat(32)))
  assert.equal(wrongTx.status(),409)
  assert.equal(wrongTx.headers()['payment-response'],undefined)
  assert.equal((await status()).expiresAt,initial.expiresAt)
  assert.equal((await status()).renewal?.remaining,1)
  await page.reload()
  const [revoked]=await Promise.all([page.waitForResponse('**/api/lease/revoke'),click('Revoke agent')])
  assert.equal(revoked.status(),200)
  assert.equal((await status()).renewal,null)
  assert.ok([401,403].includes((await agent('renew',token)).status))

  const [manual]=await Promise.all([page.waitForResponse('**/api/lease/order'),click('Renew lease')])
  assert.equal(manual.status(),200)
  const {order:second}=await manual.json() as {order:Order}
  assert.notEqual(second.id,first.id)
  assert.notEqual(await challenge(second),address)
  assert.equal((await api('pay/'+second.id,proof(second,firstTx))).status(),409)
  assert.equal((await status()).expiresAt,initial.expiresAt)
  const secondTx='bb'.repeat(32)
  await page.getByLabel('Zcash transaction ID',{exact:true}).fill(secondTx)
  // Forward the real browser submission once, but discard the committed reply
  // before the wallet receives it. Only the test harness can see that reply.
  const endpoint=url+'/api/lease/pay/'+second.id
  const forwarded:APIResponse[]=[]
  await page.route(endpoint,async route=>{
    if(!route.request().headers()['payment-signature'])return route.continue()
    forwarded.push(await route.fetch({maxRedirects:0,maxRetries:0}))
    await route.abort('connectionreset')
  })
  await Promise.all([page.waitForEvent('requestfailed',r=>r.url()===endpoint),click('Verify payment')])
  assert.equal(forwarded.length,1)
  const [extended]=forwarded
  assert.equal(extended.status(),200)
  const paidHeader=extended.headers()['payment-response']
  assert.ok(paidHeader)
  const original=await extended.json()
  assert.equal(original.status,'paid')
  assert.equal(original.receipt.invoice,second.id)
  assert.equal(original.receipt.transaction,secondTx)
  assert.deepEqual(JSON.parse(Buffer.from(paidHeader,'base64').toString()),original.receipt)
  // Stop the wallet, custody and witness processes. Keep only the existing
  // storage directory, browser session and disposable wire fixture.
  await page.goto('about:blank')
  await service.close()
  service=await launchLocal({...options,port:Number(new URL(url).port),build:false})
  assert.ok(service.owned)
  assert.equal(service.url,url)
  await page.goto(url+'/workspace/#/lease')
  await page.getByText('Latest payment receipt',{exact:true}).click()
  assert.deepEqual(JSON.parse(await page.locator('.lease details pre').innerText()),original.receipt)
  const retry=await api('pay/'+second.id)
  assert.equal(retry.status(),200)
  assert.equal(retry.headers()['payment-response'],paidHeader)
  assert.deepEqual(await retry.json(),original)
  const final=await status()
  assert.ok(final.expiresAt)
  assert.equal(final.expiresAt,original.receipt.expiresAt)
  assert.equal(final.order,null)
  assert.equal(Date.parse(final.expiresAt)-Date.parse(initial.expiresAt),30*86400000)
  assert.equal(final.quotaBytes,initial.quotaBytes)
  assert.equal(forwarded.length,1)
  // A hosted service can exempt the operator's wallet. Preserve any prior
  // receipt but hide expired or active terms and block further purchases.
  await page.goto('about:blank')
  await service.close()
  service=await launchLocal({...options,env:{...options.env,ZWEB_STORAGE_OWNER:id},port:Number(new URL(url).port),build:false})
  assert.ok(service.owned)
  assert.equal(service.url,url)
  await page.goto(url+'/workspace/#/lease')
  await checkSelfHosted()
  await page.getByText('Previous payment receipt',{exact:true}).click()
  assert.deepEqual(JSON.parse(await page.locator('.lease details pre').innerText()),original.receipt)
  assert.deepEqual(errors,[])
  console.log('Verified local and designated operator storage without quotas, purchase controls or active billing.')
  console.log('Recovered the original receipt after losing the committed response and restarting services. One proof submission, one extension.')
  console.log('Verified two x402 lease periods, agent grant and revocation, distinct receivers and exactly-once extensions with isolated Rust fixtures.')
}finally{
  try{await browser?.close()}finally{
    try{await service?.close()}finally{
      fixture.kill()
      await fixture.exited
      await rm(dir,{recursive:true,force:true})
    }
  }
}
