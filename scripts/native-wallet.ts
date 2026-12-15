// Browser acceptance for the installed wallet. Only static application files
// and the portable DWN/relay endpoints are reachable from either profile.
// The loopback origins share the localhost RP ID. The profiles have
// separate storage, authenticators, credential IDs and application origins.
import assert from 'node:assert/strict'
import {mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Page} from 'playwright'
import {fingerprint,verifyReceiptSync} from '../packages/dwn/index.ts'
import {verify} from '../packages/identity/index.ts'
import {info,type Page as Inventory} from '../packages/wallet/provider.ts'
import {launchLocal} from './local.ts'
import {authState,client,device} from './native-test.ts'

const profile=Bun.argv.includes('--optimized')?'release':'debug'
const binary=join(import.meta.dir,'../backend/target',profile,'web5')
const root=await mkdtemp(join(tmpdir(),'zw-native-'))
const services=new Set<{close:()=>Promise<void>}>()
async function stop(service:{close:()=>Promise<void>}){
  await service.close()
  services.delete(service)
}
async function node(name:string,port=0){
  const service=await launchLocal({
    binary,port,build:false,reuse:false,dataDir:join(root,name),
    env:{PATH:Bun.env.PATH,HOME:root,TMPDIR:root}
  })
  assert(service.owned)
  services.add(service)
  return service
}

const privateName='private-'+crypto.randomUUID()
const privateText='content-'+crypto.randomUUID()
const payloadSize=9*1024*1024+1
const sensitive=[privateName,privateText,Buffer.alloc(60,0x73).toString('base64url')]
const providers=new Set<string>()
type ListRequest={nonce:string,body:{after:number,limit:number}}
type Observed=Window & typeof globalThis & {walletLists:Map<string,Promise<string|null>>}
const lists=new Map<string,ListRequest[]>()
let relay=''
let requests=0
const violations=new Set<string>()
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
const visit=(page:Page,name:string)=>page.getByRole('link',{name,exact:true}).click()
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const identity=(page:Page)=>page.locator('code[aria-label="Wallet DID"]').innerText()
const status=(page:Page)=>page.locator('p[aria-label="Provider status"][role=status]')
const sync=(page:Page)=>page.locator('p[aria-label="Provider sync"][data-syncing=false][role=status]')
const verified=(n:number)=>'Verified '+n+' provider'+(n===1?'':'s')+'.'

async function install(page:Page,app:string){
  const replies=new Map<string,number>()
  // Chromium can evict a streamed response before Playwright can read it.
  // Clone only signed inventory replies in this disposable page. Keep
  // normal networking, browser CORS checks and the client's reader intact.
  await page.addInitScript(()=>{
    const copies=new Map<string,Promise<string|null>>()
    Object.defineProperty(window,'walletLists',{value:copies})
    const host:Window=window
    const send=host.fetch.bind(host)
    host.fetch=async(input,options)=>{
      const response=await send(input,options)
      if(response.ok&&response.url.endsWith('/api/edge/list')&&typeof options?.body==='string'){
        const {nonce}=JSON.parse(options.body)
        copies.set(nonce,response.clone().text().catch(()=>null))
      }
      return response
    }
  })
  // Plant an ambient cookie in each isolated context. Even on localhost,
  // where ports share a cookie jar, a successful provider call must omit it.
  await page.context().addCookies([{url:app,name:'ambient',value:crypto.randomUUID()}])
  page.on('pageerror',()=>violations.add('Uncaught client error'))
  page.on('response',res=>{
    if(!res.ok()||res.request().method()!=='POST')return
    replies.set(res.url(),(replies.get(res.url())??0)+1)
    if(res.url().endsWith('/api/edge/list'))
      lists.get(new URL(res.url()).origin)?.push(res.request().postDataJSON() as ListRequest)
  })
  await page.context().route('**/*',async route=>{
    const request=route.request()
    const url=new URL(request.url())
    if(url.origin===app&&request.method()==='GET'&&!url.search&&
      (['/','/wallet-worker.js','/mark.svg','/manifest.webmanifest','/favicon.ico'].includes(url.pathname)||url.pathname.startsWith('/assets/')))
      return route.continue()
    const allowed=request.method()==='POST'&&!url.search&&(
      providers.has(url.origin)&&/^\/api\/edge\/(info|policy|list|read|start|part|cancel)$/.test(url.pathname)||
      url.origin===relay&&/^\/api\/edge\/relay\/(put|get)$/.test(url.pathname))
    if(!allowed){
      violations.add('Unexpected network request outside portable APIs')
      return route.abort()
    }
    requests++
    const headers=await request.allHeaders()
    const body=request.postDataBuffer()
    if(headers.cookie||headers.authorization||sensitive.some(item=>body?.includes(item))){
      violations.add('Exposed credential, private data or pairing secret')
      return route.abort()
    }
    await route.continue()
  })
  await page.goto(app)
  await page.waitForFunction(()=>!!navigator.serviceWorker.controller)
  return (origin:string,action:string)=>replies.get(origin+'/api/edge/'+action)??0
}

// Prior success messages may still be visible while local encryption runs.
// Require a new write followed by a completed inventory read at each node.
async function replicated<T>(page:Page,origins:string[],action:()=>Promise<T>){
  const checks=origins.map(async origin=>{
    let written=false
    const reply=await page.waitForResponse(res=>{
      if(!res.ok()||res.request().method()!=='POST')return false
      if(res.url()===origin+'/api/edge/part')written=true
      return written&&res.url()===origin+'/api/edge/list'
    },{timeout:90000})
    assert(!await reply.finished(),'Provider inventory request did not complete')
  })
  const [result]=await Promise.all([action(),...checks] as const)
  return result
}

// Validate the signed receipts from both nodes independently of the UI's
// progress indicator. Both pinned keys must attest to the same record IDs.
async function records(page:Page,origin:string,pin:string,did:string){
  const {publicKeyJwk}=await info(origin)
  assert.equal(fingerprint(publicKeyJwk),pin)
  const requests=lists.get(origin)??[]
  const nonces=requests.map(request=>request.nonce)
  assert(nonces.length>0&&new Set(nonces).size===nonces.length,'Missing or repeated inventory nonce')
  const bodies=await page.evaluate(keys=>{
    const copies=(window as Observed).walletLists
    return Promise.all(keys.map(key=>{
      const body=copies.get(key)
      copies.delete(key)
      return body
    }))
  },nonces)
  const ids=new Set<string>()
  const sequences=new Map<number,string>()
  let head=0,bytes=0
  for(const [index,request] of requests.entries()){
    const raw=bodies[index]
    assert(raw,'Missing signed inventory reply')
    const inventory:Inventory=JSON.parse(raw)
    const {after,limit}=request.body
    const {items,cursor,more}=inventory
    assert.equal(fingerprint(inventory.publicKeyJwk),pin)
    assert(inventory.head>=head&&cursor<=inventory.head&&more===(cursor<inventory.head))
    assert(items.length<=limit&&cursor===after+items.length&&(!more||items.length>0))
    head=inventory.head
    for(const [offset,item] of items.entries()){
      verifyReceiptSync(item,{origin,publicKeyJwk,account:did})
      assert(!item.deleted&&item.seq===after+offset+1)
      assert(!sequences.has(item.seq)||sequences.get(item.seq)===item.id,'Conflicting signed sequence')
      sequences.set(item.seq,item.id)
      if(!ids.has(item.id))bytes+=item.bytes
      ids.add(item.id)
    }
  }
  lists.delete(origin)
  assert(bytes>payloadSize&&ids.size===head&&sequences.size===head,'Incomplete signed inventory for encrypted folder')
  return ids
}

async function reopen(page:Page,did:string){
  await click(page,'Lock wallet')
  await button(page,'Unlock wallet').waitFor()
  await page.reload()
  const before=authState(page).assertions
  await click(page,'Unlock wallet')
  await visit(page,'DID & keys')
  assert.equal(await identity(page),did)
  assert.equal(authState(page).assertions,before+1)
}

async function add(page:Page,url:string,count:number){
  const expected=fingerprint((await info(url)).publicKeyJwk)
  await field(page,'Provider origin').fill(url)
  await click(page,'Check provider')
  await page.getByText(expected,{exact:true}).waitFor()
  assert(await button(page,'Add provider').isDisabled())
  await field(page,'I verified this fingerprint').check()
  await click(page,'Add provider')
  await status(page).filter({hasText:verified(count)}).waitFor({timeout:90000})
  await page.getByRole('heading',{name:url,exact:true}).waitFor()
  return expected
}

async function pair(source:Page,target:Page,did:string){
  await visit(source,'Devices')
  await field(source,'Relay origin').fill(relay)
  await click(source,'Show pairing QR')
  const invitation=JSON.parse(await field(source,'Pairing invitation').inputValue())
  assert(invitation.did===did&&invitation.relay===relay&&invitation.gateway===null&&
    invitation.descriptor===null&&typeof invitation.secret==='string'&&invitation.secret.length>32)
  sensitive.push(invitation.secret)
  // Do not paste the invitation. Exercise the actual renderer and image decoder.
  const buffer=await source.getByRole('img',{name:'Device link QR code'}).screenshot()
  await click(target,'Link this device')
  await field(target,'Pairing invitation').fill('https://invalid.test/invite')
  assert(await button(target,'Request access').isDisabled())
  await target.locator('input[aria-label="Choose QR image"]').setInputFiles({name:'device.png',mimeType:'image/png',buffer})
  await target.getByText(did,{exact:true}).waitFor()
  await click(target,'Request access')
  const digits=(await target.locator('output[aria-label="Comparison number"]').innerText()).replace(/\s/g,'')
  assert(/^\d{8}$/.test(digits))
  const input=field(source,'Comparison number')
  await input.fill((digits[0]==='0'?'1':'0')+digits.slice(1))
  assert(await button(source,'Approve device').isDisabled())
  assert.equal(authState(target).creates,0)
  const before=authState(source).assertions
  await input.fill(digits)
  await click(source,'Approve device')
  await source.getByRole('heading',{name:'Device approved'}).waitFor()
  assert.equal(authState(source).assertions,before+1)
  await click(target,'Create passkey')
  assert.equal(await identity(target),did)
  assert.equal(authState(target).creates,1)
  assert(authState(source).credentialId!==authState(target).credentialId)
  await click(source,'Done')
  await target.getByText(/This linked device has its own signing key/).waitFor()
  assert.equal(await button(target,'Rotate controller').count(),0)
}

const pages:Page[]=[]
let stage='install'
try{
  const app=await client()
  services.add(app)
  const other=await client()
  services.add(other)
  assert.notEqual(app.url,other.url)
  const browser=await chromium.launch()
  services.add(browser)
  const source=await device(browser,app.url,'allow')
  const target=await device(browser,other.url,'allow')
  await target.setViewportSize({width:375,height:800})
  pages.push(source,target)
  const sent=await install(source,app.url)
  const received=await install(target,other.url)

  // The first passkey, DID genesis and subsequent unlock must work without
  // a network connection, before even the first provider is running.
  stage='offline-create'
  await source.context().setOffline(true)
  await source.reload()
  await field(source,'Display name').fill(privateName)
  await click(source,'Create wallet')
  const did=await identity(source)
  assert.match(did,/^did:zweb:solo:/)
  assert.equal(authState(source).creates,1)
  await source.getByText('DID document',{exact:true}).click()
  const doc=JSON.parse(await field(source,'DID document JSON').innerText())
  await source.getByText('Signed key history',{exact:true}).click()
  const [history]=await Promise.all([source.waitForEvent('download'),click(source,'Export public history')])
  const inception=verify(JSON.parse(await readFile(await history.path(),'utf8')))
  assert(inception.did===did&&inception.version===1)
  assert.deepEqual(inception.document,doc)
  await reopen(source,did)
  assert.equal(requests,0)
  assert.equal(violations.size,0)
  console.log('Offline wallet creation, DID verification and unlock passed.')
  await source.context().setOffline(false)

  stage='providers'
  const first=await node('first')
  const survivor=await node('survivor')
  const replacement=await node('replacement')
  const mailbox=await node('mailbox')
  relay=mailbox.url
  for(const server of [first,survivor,replacement])providers.add(server.url)
  await visit(source,'Storage providers')
  const firstPin=await add(source,first.url,1)
  const survivorPin=await add(source,survivor.url,2)
  assert.notEqual(firstPin,survivorPin)
  await visit(source,'Private storage')
  await sync(source).filter({hasText:verified(2)}).waitFor()
  stage='folder-write'
  const dir=join(root,privateName)
  const file=privateName+'/nested/multi.bin'
  const data=Buffer.alloc(payloadSize,0x73)
  data.write(privateText)
  data.write(privateText,data.length-privateText.length)
  await mkdir(join(dir,'nested'),{recursive:true})
  await writeFile(join(dir,'nested','multi.bin'),data)
  await writeFile(join(dir,'sibling.txt'),privateText)
  lists.set(first.url,[])
  lists.set(survivor.url,[])
  const before=authState(source).assertions
  const [chooser]=await Promise.all([source.waitForEvent('filechooser'),click(source,'Add folder')])
  await replicated(source,[first.url,survivor.url],()=>chooser.setFiles(dir))
  await source.getByText('Stored 2 files.',{exact:true}).waitFor({timeout:90000})
  await sync(source).filter({hasText:verified(2)}).waitFor({timeout:90000})
  assert.equal(authState(source).assertions,before+1)
  assert(sent(first.url,'part')>0&&sent(survivor.url,'part')>0)
  stage='folder-receipts'
  const originals=await records(source,first.url,firstPin,did)
  assert(originals.size>2)
  assert.deepEqual(await records(source,survivor.url,survivorPin,did),originals)
  console.log('Encrypted folder replicated with a single passkey approval.')
  stage='qr-pair'
  await visit(source,'DID & keys')
  await stop(app)
  await stop(first)
  await reopen(source,did)
  await pair(source,target,did)
  assert(sent(relay,'relay/put')>0&&received(relay,'relay/put')>0)
  console.log('Independent QR enrollment passed.')
  stage='failover'
  await click(source,'Lock wallet')
  await source.context().setOffline(true)
  await stop(mailbox)
  await stop(other)
  await target.context().setOffline(true)
  await reopen(target,did)
  await target.context().setOffline(false)
  await visit(target,'Private storage')
  await sync(target).filter({hasText:'Pending: '+first.url+' unavailable. '+verified(1)}).waitFor({timeout:90000})
  assert(received(survivor.url,'read')>0)
  await field(target,'Select '+privateName+'/sibling.txt').waitFor()
  await field(target,'Select '+file).check()
  const [download]=await Promise.all([target.waitForEvent('download'),click(target,'Download')])
  assert((await readFile(await download.path())).equals(data),'Downloaded bytes differ')

  stage='replacement'
  await visit(target,'Storage providers')
  await click(target,'Remove '+first.url)
  await click(target,'Confirm removal')
  await status(target).filter({hasText:first.url+' has not acknowledged removal'}).waitFor({timeout:90000})
  assert.equal(await target.getByRole('heading',{name:first.url,exact:true}).count(),0)
  lists.set(replacement.url,[])
  const newPin=await replicated(target,[replacement.url],()=>add(target,replacement.url,2))
  assert(![firstPin,survivorPin].includes(newPin)&&received(replacement.url,'part')>0)
  assert.deepEqual(await records(target,replacement.url,newPin,did),originals)
  stage='note-write'
  await visit(target,'Private storage')
  await sync(target).filter({hasText:verified(2)}).waitFor()
  const writes=received(replacement.url,'part')
  const approvals=authState(target).assertions
  await click(target,'New note')
  await field(target,'Title').fill(privateName)
  await field(target,'Note').fill(privateText)
  await replicated(target,[survivor.url,replacement.url],()=>click(target,'Save note'))
  await target.getByText('Note saved.',{exact:true}).waitFor()
  await sync(target).filter({hasText:verified(2)}).waitFor()
  assert.equal(authState(target).assertions,approvals+1)
  assert(received(replacement.url,'part')>writes)
  await click(target,privateName)
  await target.getByText(privateText,{exact:true}).waitFor()
  await visit(target,'DID & keys')
  assert.equal(await identity(target),did)

  stage='revoke'
  await visit(target,'Devices')
  await click(target,'Remove device 1')
  const removals=authState(target).assertions
  await click(target,'Confirm removal')
  await target.getByText(/Device removed\..*Policy verified at 2 providers\./).waitFor()
  await target.locator('.lw-device').filter({hasText:'Linked device'}).waitFor({state:'detached'})
  assert.equal(authState(target).assertions,removals+1)
  await click(target,'Lock wallet')
  stage='stale-denial'
  await stop(survivor)
  const restarted=await node('survivor',Number(new URL(survivor.url).port))
  assert.equal(fingerprint((await info(restarted.url)).publicKeyJwk),survivorPin)
  await source.context().setOffline(false)
  await click(source,'Unlock wallet')
  await visit(source,'Storage providers')
  const [denial]=await Promise.all([
    source.waitForResponse(res=>res.url()===survivor.url+'/api/edge/policy'),
    click(source,'Sync providers')
  ])
  assert.equal(denial.status(),403)

  // A local cache is not an available replica. The surviving device must
  // report an outage even though it still has a usable, authenticated copy.
  stage='outage'
  await stop(restarted)
  await stop(replacement)
  await click(target,'Unlock wallet')
  await visit(target,'Private storage')
  const outage=await sync(target).filter({hasText:verified(0)}).innerText()
  assert(outage.includes(survivor.url+' unavailable')&&outage.includes(replacement.url+' unavailable'))
  await click(target,privateName)
  await target.getByText(privateText,{exact:true}).waitFor()
  assert.deepEqual([...violations],[])
  console.log('Installed wallet verified offline creation, independent QR enrollment, encrypted folder failover, provider replacement and persistent device revocation.')
}catch(error){
  console.error('Native wallet stage: '+stage)
  for(const page of pages){
    const messages=await page.locator('[role=alert], [aria-label="Provider sync"], [aria-label="Provider status"], .lw-device-panel [role=status]').allTextContents().catch(()=>[])
    for(const message of messages)if(!sensitive.some(item=>message.includes(item)))console.warn(message.slice(0,180))
  }
  for(const violation of violations)console.warn(violation)
  throw error
}finally{
  try{await Promise.all([...services].map(server=>server.close()))}
  finally{await rm(root,{recursive:true,force:true})}
}
