// Exercise two independent shielded payments without accessing a node, spending keys or funds.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'

type Order={id:string,required:{x402Version:number,resource:{url:string},accepts:{payTo:string,amount:string,network:string,scheme:string}[]}}
type Status={plan:{days:number,amount:string,bytes:number},renewal:{remaining:number}|null,order:Order|null,quotaBytes:number,freeBytes:number,active:boolean,expiresAt:string|null}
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
  service=await launchLocal({port:0,build:!prebuilt,dataDir:join(dir,'wallet'),reuse:false,
    env:{PATH:process.env.PATH,HOME:dir,TMPDIR:dir,WEB5_STATIC_DIR:dist,
      WEB5_ZEBRA_RPC_URL:rpc,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),
      WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock'),WEB5_ZEC_ZATS:'10000',ZWEB_LEASE_ZATS:'10000',
      ZWEB_LEASE_DAYS:'30',ZWEB_LEASE_POOL:'ironwood'}})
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
    return res.json()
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
  await page.goto(url)
  await page.getByLabel('Display name').fill('Lease integration test')
  await click('Create wallet')
  await page.getByText('No organizations yet').waitFor()
  await page.goto(url+'/#/lease')
  const empty=await status()
  assert.equal(empty.active,false)
  assert.equal(empty.quotaBytes,empty.freeBytes)
  assert.equal(empty.plan.days,30)
  await page.getByLabel('Renewal periods',{exact:true}).fill('2')
  const [grant]=await Promise.all([page.waitForResponse('**/api/lease/grant'),click('Authorize agent')])
  assert.equal(grant.status(),200)
  const {token}=await grant.json() as {token:string}
  assert.ok(token)
  const renewal=await agent('renew',token)
  assert.equal(renewal.status,200)
  const {order:first}=await renewal.json() as {order:Order}
  const address=await challenge(first)
  const firstTx='ba'.repeat(32)
  const firstPayment=proof(first,firstTx)
  const paid=await agent('pay/'+first.id,token,firstPayment)
  assert.equal(paid.status,200)
  assert.ok(paid.headers.get('payment-response'))
  assert.equal((await paid.json() as {status:string}).status,'paid')
  const initial=await status()
  assert.ok(initial.active&&initial.expiresAt)
  assert.equal(initial.renewal?.remaining,1)
  assert.equal(initial.quotaBytes,empty.plan.bytes)
  assert.equal((await agent('renew',token)).ok,false,'A renewal agent must wait until the renewal window')
  assert.equal((await api('pay/'+first.id,firstPayment)).status(),200)
  assert.equal((await status()).expiresAt,initial.expiresAt)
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
  const [extended]=await Promise.all([page.waitForResponse(res=>res.url()===url+'/api/lease/pay/'+second.id && res.status()!==402),click('Verify payment')])
  assert.equal(extended.status(),200)
  assert.ok(extended.headers()['payment-response'])
  const final=await status()
  assert.ok(final.expiresAt)
  assert.equal(Date.parse(final.expiresAt)-Date.parse(initial.expiresAt),30*86400000)
  assert.equal(final.quotaBytes,initial.quotaBytes)
  assert.equal((await api('pay/'+second.id,proof(second,secondTx))).status(),200)
  assert.equal((await status()).expiresAt,final.expiresAt)
  assert.deepEqual(errors,[])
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
