// Exercise the actual provider and discovery screens against isolated Rust
// DWNs. No wallet is preloaded, no service impersonates a controller and no
// public discovery peer is contacted.
import assert from 'node:assert/strict'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Page} from 'playwright'
import {fingerprint} from '../packages/dwn/index.ts'
import {hash} from '../packages/kernel/index.ts'
import {resolve,verifyPublication,type Publication} from '../packages/wallet/directory.ts'
import {info} from '../packages/wallet/provider.ts'
import {launchLocal} from './local.ts'
import {authState,client,device} from './native-test.ts'

const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const root=await mkdtemp(join(tmpdir(),'zw-pub-'))
const close:{close:()=>Promise<void>}[]=[]
async function node(name:string){
  const service=await launchLocal({binary,build:false,reuse:false,port:0,dataDir:join(root,name),
    env:{PATH:Bun.env.PATH,HOME:root,TMPDIR:root}})
  close.push(service)
  assert(service.owned)
  return service.url
}
const button=(p:Page,name:string)=>p.getByRole('button',{name,exact:true})
const click=(p:Page,name:string)=>button(p,name).click()
const label=(p:Page,name:string)=>p.getByLabel(name,{exact:true})
const visit=(p:Page,name:string)=>p.getByRole('link',{name,exact:true}).click()
const didOf=(p:Page)=>p.locator('code[aria-label="Wallet DID"]').innerText()
const status=(p:Page,message:string)=>p.getByRole('status',{name:'Provider status'})
  .filter({hasText:message}).waitFor({timeout:90000})
const directory=(p:Page,message:string)=>p.getByRole('status',{name:'Directory status'})
  .filter({hasText:message}).waitFor()

async function pair(source:Page,target:Page,relay:string,did:string){
  await visit(source,'Devices')
  await label(source,'Relay origin').fill(relay)
  await click(source,'Show pairing QR')
  await click(target,'Link this device')
  await label(target,'Pairing invitation').fill(await label(source,'Pairing invitation').inputValue())
  await target.getByText(did,{exact:true}).waitFor()
  await click(target,'Request access')
  const digits=(await target.locator('output[aria-label="Comparison number"]').innerText()).replace(/\s/g,'')
  assert.match(digits,/^\d{8}$/)
  await label(source,'Comparison number').fill(digits)
  await click(source,'Approve device')
  await source.getByRole('heading',{name:'Device approved'}).waitFor()
  await click(target,'Create passkey')
  assert.equal(await didOf(target),did)
  await click(source,'Done')
  for(const p of [source,target])await visit(p,'Storage providers')
}
async function connect(p:Page,origin:string,action:'Add provider'|'Get existing settings',count:number){
  const pin=fingerprint((await info(origin)).publicKeyJwk)
  await label(p,'Provider origin').fill(origin)
  await click(p,'Check provider')
  await p.getByText(pin,{exact:true}).waitFor()
  assert(await button(p,'Add provider').isDisabled())
  assert(await button(p,'Get existing settings').isDisabled())
  if(count===1){
    await label(p,'I verified this fingerprint').check()
    await label(p,'Provider origin').fill(origin+'/')
    assert.equal(await button(p,'Add provider').count(),0,'Previous trust survived an edited endpoint')
    await click(p,'Check provider')
    await p.getByText(pin,{exact:true}).waitFor()
    assert(await button(p,'Add provider').isDisabled())
  }
  await label(p,'I verified this fingerprint').check()
  const before=authState(p).assertions
  await click(p,action)
  await status(p,'Verified '+count+' provider'+(count===1?'':'s')+'.')
  assert.equal(authState(p).assertions,before+1)
  return pin
}

try{
  const first=await client()
  close.push(first)
  const second=await client()
  close.push(second)
  const gateway=await node('gateway')
  const hidden=await node('private')
  const advertised=await node('public')
  const browser=await chromium.launch()
  close.push(browser)
  const owner=await device(browser,first.url)
  const linked=await device(browser,second.url)
  await linked.setViewportSize({width:360,height:760})
  let queries=0,rollback=false
  const violations=new Set<string>()
  const sent:Publication[]=[]
  for(const [p,url] of [[owner,first.url],[linked,second.url]] as const){
    p.on('pageerror',()=>violations.add('Unhandled browser error'))
    await p.route('**/*',async route=>{
      const request=route.request()
      const {origin,pathname,search}=new URL(request.url())
      if(origin===url&&request.method()==='GET'&&!search)return route.continue()
      const headers=await request.allHeaders()
      if(search||request.method()!=='POST'||headers.cookie||headers.authorization||
        ![gateway,hidden,advertised].includes(origin)||!pathname.startsWith('/api/edge/')||
        pathname.startsWith('/api/edge/lease/')){
        violations.add('Unexpected request or ambient login')
        return route.abort()
      }
      if(pathname.startsWith('/api/edge/directory/')){
        queries++
        if(origin!==gateway||request.postData()?.includes(hidden)){
          violations.add('Disclosed a private destination')
          return route.abort()
        }
        if(pathname.endsWith('/publish')){
          sent.push(request.postDataJSON().publication)
          if(sent.length===1){
            // The directory commits. Only its acknowledgement is lost.
            await route.fetch({maxRedirects:0})
            return route.abort('failed')
          }
        }else if(rollback){
          return route.fulfill({json:{publication:sent[0]},headers:{'Access-Control-Allow-Origin':url}})
        }
      }
      return route.continue()
    })
    await p.goto(url)
  }
  await label(owner,'Display name').fill('Provider acceptance')
  await click(owner,'Create wallet')
  const did=await didOf(owner)
  await pair(owner,linked,gateway,did)
  await connect(owner,hidden,'Add provider',1)
  const pin=await connect(owner,advertised,'Add provider',2)
  // Linked before the first provider existed. Catch up via a confirmed DWN
  // without writing a competing branch or acquiring a controller key.
  await connect(linked,advertised,'Get existing settings',2)
  await linked.getByRole('heading',{name:hidden,exact:true}).waitFor()
  assert.equal(await button(linked,'Publish storage endpoints').count(),0)
  assert.equal(queries,0,'Discovery must be opt-in')
  await label(owner,'Directory gateway').fill(gateway)
  const approval='I understand these endpoints will be public'
  const publish='Publish storage endpoints'
  assert(await label(owner,approval).isDisabled())
  assert(!await label(owner,'Include '+hidden).isChecked())
  await label(owner,'Include '+advertised).check()
  await label(owner,approval).check()
  await label(owner,'Include '+hidden).check()
  assert(await button(owner,publish).isDisabled(),'Changing public endpoints must invalidate prior consent')
  await label(owner,'Include '+hidden).uncheck()
  await label(owner,approval).check()
  await click(owner,publish)
  await owner.getByRole('alert',{name:'Directory status'}).filter({hasText:'Delivery is unconfirmed'}).waitFor()
  const confirmed=await resolve(gateway,did)
  assert.equal(confirmed.version,1)
  assert.deepEqual(confirmed.services,[{origin:advertised,pin}])
  assert.equal(confirmed.digest,verifyPublication(sent[0],did).digest)
  await click(owner,'Lock wallet')
  await button(owner,'Unlock wallet').waitFor()
  await owner.reload()
  await click(owner,'Unlock wallet')
  await visit(owner,'Storage providers')
  await label(owner,'Directory gateway').fill(gateway)
  assert(await label(owner,'Include '+advertised).isChecked())
  assert(!await label(owner,'Include '+hidden).isChecked())
  await label(owner,approval).check()
  await click(owner,publish)
  await directory(owner,'directory accepted')
  assert.equal(sent.length,2)
  assert.equal(hash(sent[0]),hash(sent[1]),'Retry signed a conflicting record')
  await label(linked,'Directory gateway').fill(gateway)
  await label(linked,'DID to resolve').fill(did)
  await click(linked,'Resolve DID')
  await directory(linked,'Verified the controller signature')
  const result=label(linked,'Resolved DID document')
  assert.deepEqual(JSON.parse(await result.innerText()),confirmed.document)
  assert.equal(await linked.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false)
  // Withdrawal must remain possible after retiring even the final DWN.
  for(const origin of [hidden,advertised]){
    await click(owner,'Remove '+origin)
    await click(owner,'Confirm removal')
    await status(owner,origin===hidden?'Verified 1 provider.':'Saved on this device.')
  }
  await label(owner,'I understand this withdrawal will be public').check()
  await click(owner,'Publish withdrawal')
  await directory(owner,'Published an empty list')
  const withdrawn=await resolve(gateway,did,confirmed.publication)
  assert.equal(withdrawn.version,2)
  assert.equal(withdrawn.services.length,0)
  await click(linked,'Resolve DID')
  await linked.getByText('This version lists no endpoints.',{exact:true}).waitFor()
  assert.deepEqual(JSON.parse(await result.innerText()),withdrawn.document)
  rollback=true
  await click(linked,'Resolve DID')
  await linked.getByRole('alert',{name:'Directory status'}).filter({hasText:/rollback|conflicting predecessor/i}).waitFor()
  assert.equal(await result.count(),0)
  assert.deepEqual([...violations],[])
  console.log('Verified signed provider catch-up, opt-in discovery, exact retransmission, endpoint withdrawal and stale reply rejection.')
}finally{
  for(const item of close.reverse())await item.close()
  await rm(root,{recursive:true,force:true})
}
