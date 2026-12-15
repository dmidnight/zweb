// Disposable loopback wallet. Build the console and the Rust service first
// (debug by default, release for --optimized).
import assert from 'node:assert/strict'
import {cp,mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type Browser,type Page} from 'playwright'
import {fanout,recordID,verifyReceipt,type Scope,type Provider,type RecordItem,type Receipt} from '../packages/dwn/index.ts'
import {chunkBytes,chunkPrefix,sealFile,openFile,openManifest} from '../packages/dwn/drive.ts'
import {hash} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'
import {browserProof} from './test-device.ts'

const root=await mkdtemp(join(tmpdir(),'z-dwn-'))
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const freeBytes=768*1024
const batchPath='/api/dwn/batch'
const folder='folder-'+crypto.randomUUID()
const title='note-'+crypto.randomUUID()
const note='confidential note '+crypto.randomUUID()
const largeName=crypto.randomUUID()+'.bin'
const marker='chunk-'+crypto.randomUUID()
const large=Buffer.alloc(565*1024,0x53)
for(let i=0;i<large.length;i+=256*1024)large.write(marker,i)
const folderFiles=new Map([
  [folder+'/nested/'+crypto.randomUUID()+'.txt',Buffer.from('nested '+crypto.randomUUID())],
  [folder+'/'+crypto.randomUUID()+'.txt',Buffer.from('sibling '+crypto.randomUUID())]
])
const filename=crypto.randomUUID()+'.txt'
const payload='private record '+crypto.randomUUID()
const input=Buffer.from(payload)
const secrets=[folder,title,note,marker,largeName,filename,payload,
  ...[...folderFiles].flatMap(([path,data])=>[path.split('/').at(-1)!,data.toString()])]
  .flatMap(v=>[v,Buffer.from(v).toString('base64url'),Buffer.from(v).toString('hex')])
const errors:string[]=[]
let service:LocalService|undefined,browser:Browser|undefined
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
async function storage(page:Page){
  const url=new URL(page.url())
  if(url.hash!=='#/storage')await page.goto(url.origin+'/#/storage')
  try{await field(page,'Choose files').waitFor({state:'attached',timeout:60000})}
  catch(error){
    const alerts=await page.getByRole('alert').allTextContents()
    if(alerts.length)throw Error('Unable to open encrypted storage. '+alerts.join(' '))
    throw error
  }
  assert.equal(await page.locator('input[type=password]').count(),0)
  assert.doesNotMatch(await page.locator('main').innerText(),/passphrase/i)
}
async function wallet(browser:Browser,url:string,name:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(30000)
  await page.route('**/*',route=>{
    const req=route.request()
    if(new URL(req.url()).origin!==url){
      errors.push('External request')
      return route.abort()
    }
    const traffic=[req.url(),JSON.stringify(req.headers()),req.postData()].join('\n')
    if(secrets.some(s=>traffic.includes(s))){
      errors.push('Unencrypted data in request')
      return route.abort()
    }
    return route.continue()
  })
  page.on('pageerror',e=>errors.push(e.name))
  const cdp=await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(url)
  await page.getByLabel('Display name').fill(name)
  await click(page,'Create wallet')
  await page.getByText('No organizations yet').waitFor()
  await storage(page)
  return page
}
type Body=Record<string,unknown>
function post(page:Page,path:string,data:Body={}){
  const origin=new URL(page.url()).origin
  return page.request.post(origin+path,{headers:{Origin:origin},data,maxRedirects:0,timeout:120000})
}
async function ok<T>(page:Page,path:string,body:Body={}):Promise<T>{
  const result=await post(page,path,body)
  assert.equal(result.status(),200,path)
  return result.json()
}
type Listed=RecordItem&{prefix?:string}
type Snapshot={items:Listed[],usedBytes:number,storageMode:string,quotaBytes:number|null,head:number,publicKeyJwk:Scope['publicKeyJwk']}
const list=(page:Page,after=0)=>ok<Snapshot>(page,'/api/dwn/list',{after})

// Exercise server-side controls independently of the UI's own validation.
async function authorization(page:Page,path:string,body:Body){
  const digest=hash(['web5.command.v1',path,body])
  const ticket=await ok<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>(page,'/api/auth/approve/options',{digest})
  const response=await page.evaluate(async opts=>(await navigator.credentials.get({
    publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
  const proof=await browserProof(page,'approve',ticket.requestId,ticket.options.challenge,response)
  const {approvalId}=await ok<{approvalId:string}>(page,'/api/auth/approve/verify',{requestId:ticket.requestId,response,...proof})
  return approvalId
}
async function approved(page:Page,path:string,body:Body){
  return post(page,path,{...body,approvalId:await authorization(page,path,body)})
}


type Grant=Scope&{id:string,bytes:number,token:string}
async function grant(page:Page,id:string,bytes:number):Promise<Grant>{
  const res=await approved(page,'/api/dwn/grant',{id,bytes})
  assert.equal(res.status(),200)
  const granted:Grant=await res.json()
  assert.equal(granted.origin,new URL(page.url()).origin)
  assert.equal(granted.id,id)
  return granted
}
function deliver(grant:Grant,ciphertext:string,signal?:AbortSignal){
  return fetch(grant.origin+'/api/dwn/deliver',{method:'POST',redirect:'error',signal,
    headers:{Authorization:'Bearer '+grant.token,'Content-Type':'application/json'},body:JSON.stringify({ciphertext})})
}
function provider(grant:Grant):Provider{
  return {...grant,async write(ciphertext,signal){
    const response=await deliver(grant,ciphertext,signal)
    assert.equal(response.status,200)
    return response.json()
  }}
}
async function replicas(browser:Browser,primary:Page,staticDir:string){
  const mirror=await launchLocal({port:0,binary,reuse:false,build:false,dataDir:join(root,'peer'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir}})
  try{
    const secondary=await wallet(browser,mirror.url,'Independent provider test')
    const local=await list(secondary)
    assert.equal(local.storageMode,'self-hosted')
    assert.equal(local.quotaBytes,null)
    const usage=await secondary.locator('main').innerText()
    assert.match(usage,/Self-hosted/)
    assert.doesNotMatch(usage,/10\s*Mi?B|Storage plan|renew lease/i)
    assert.equal(await secondary.getByRole('progressbar',{name:'Storage used'}).count(),0)
    await checkSelfHosted(secondary,local)
    const {user:{id:account}}=await ok<{user:{id:string}}>(primary,'/api/session')
    const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
    const seal=async()=>{
      const parts=await sealFile(key,account,new File([input],filename))
      assert.equal(parts.length,1)
      return parts[0]
    }
    const ciphertext=await seal()
    const bytes=Buffer.from(ciphertext,'base64url').length
    const id=recordID(ciphertext)
    const a=await grant(primary,id,bytes)
    const b=await grant(secondary,id,bytes)
    const result=await fanout(ciphertext,[provider(a),provider(b)],2)
    assert.deepEqual(result.failed,[])
    assert.ok(result.met)
    assert.equal(result.receipts.length,2)
    for(const page of [primary,secondary]){
      const record=await ok<{ciphertext:string}>(page,'/api/dwn/read',{id})
      assert.equal(record.ciphertext,ciphertext)
      assert.equal((await list(page)).usedBytes,bytes)
      const manifest=await openManifest(key,account,id,record.ciphertext)
      const reopened=await openFile(key,account,manifest,async()=>{throw Error('Unexpected chunk')})
      assert.equal(manifest.name,filename)
      assert.deepEqual(Buffer.from(await reopened.arrayBuffer()),input)
    }
    const fresh=await seal()
    assert.notEqual(fresh,ciphertext)
    const rid=recordID(fresh)
    const pending=await grant(secondary,rid,bytes)
    assert.equal((await approved(secondary,'/api/dwn/revoke',{id:rid})).status(),200)
    assert.equal((await deliver(pending,fresh)).status,403)
    assert.equal((await list(secondary)).usedBytes,bytes)
  }finally{await mirror.close()}
}
const selection=(page:Page,label:string)=>page.getByRole('checkbox',{name:'Select '+label,exact:true})
const stored=(page:Page,label:string)=>selection(page,label).waitFor()
async function pick(page:Page,button:string,files:Parameters<import('playwright').FileChooser['setFiles']>[0]){
  const [chooser]=await Promise.all([page.waitForEvent('filechooser'),click(page,button)])
  assert.ok(chooser.isMultiple())
  await chooser.setFiles(files)
}
async function batch(page:Page,action:()=>Promise<void>,scope:Scope){
  let approvals=0
  const observe=(req:import('playwright').Request)=>{
    if(new URL(req.url()).pathname==='/api/auth/approve/verify')approvals++
  }
  page.on('request',observe)
  try{
    const [response]=await Promise.all([page.waitForResponse('**'+batchPath),action()])
    assert.equal(response.status(),200)
    assert.equal(approvals,1,'one authorization for the entire group')
    const request=response.request().postDataJSON()
    const {items}=await response.json() as {items:RecordItem[]}
    const writing=Array.isArray(request.write)
    assert.deepEqual(Object.keys(request).sort(),['approvalId',writing?'write':'delete'])
    const ids:string[]=writing?request.write.map((value:string)=>{
      const bytes=Buffer.from(value,'base64url')
      assert.ok(!secrets.some(s=>bytes.includes(s)),'plaintext in a storage request')
      return recordID(value)
    }):request.delete
    assert.ok(ids.length>0)
    assert.deepEqual(items.map(i=>i.id),ids)
    for(const item of items){
      assert.equal(item.deleted,!writing)
      await verifyReceipt(item,scope)
    }
    assert.equal((await post(page,batchPath,request)).status(),403,'consumed approvals cannot be replayed')
    return {items,ids,request}
  }finally{page.off('request',observe)}
}

async function checkSelfHosted(page:Page,local:Snapshot){
  const {user:{id:account}}=await ok<{user:{id:string}}>(page,'/api/session')
  const scope={account,origin:new URL(page.url()).origin,publicKeyJwk:local.publicKeyJwk}
  // Cross the hosted allowance with one file, including a one-byte final chunk.
  const bytes=Buffer.alloc(Math.ceil(10*1024*1024/chunkBytes)*chunkBytes+1,0x31)
  bytes.write(marker)
  page.setDefaultTimeout(120000)
  const uploaded=await batch(page,()=>field(page,'Choose files').setInputFiles({
    name:largeName,mimeType:'application/octet-stream',buffer:bytes
  }),scope)
  await stored(page,largeName)
  const used=await list(page)
  assert.ok(used.usedBytes>bytes.length)
  assert.equal(used.quotaBytes,null)
  await checkDownload(page,largeName,bytes)
  await selection(page,largeName).check()
  await click(page,'Delete')
  const removed=await batch(page,()=>click(page,'Confirm delete'),scope)
  assert.deepEqual(removed.ids.sort(),uploaded.ids.sort())
  assert.equal((await list(page)).usedBytes,0)
}

async function checkDownload(page:Page,name:string,expected:Buffer){
  await selection(page,name).check()
  const [download]=await Promise.all([page.waitForEvent('download'),click(page,'Download')])
  assert.equal(download.suggestedFilename(),name)
  assert.ok((await readFile(await download.path())).equals(expected),'inexact plaintext download')
  await selection(page,name).uncheck()
}

async function checkExports(page:Page,items:Listed[],records:string[]){
  const details=field(page,'Details for '+largeName)
  const exported=async(action:string)=>{
    const [download]=await Promise.all([page.waitForEvent('download'),click(page,action)])
    const json=await readFile(await download.path(),'utf8')
    assert.ok(!secrets.some(s=>json.includes(s)),'plaintext in a sealed export')
    return JSON.parse(json)
  }
  await details.click()
  const receipt=await exported('Export receipt')
  const group:Receipt[]=await exported('Export all receipts')
  const {id,ciphertext,chunks}=await exported('Export ciphertext')
  const index=items.findIndex(row=>row.id===id)
  assert.ok(index>=0 && ciphertext===records[index])
  assert.deepEqual(receipt,items[index].receipt)
  const expected=items.filter(row=>row.prefix===chunkPrefix).map(row=>row.id).sort()
  assert.ok(expected.length>1)
  assert.deepEqual(Object.keys(chunks).sort(),expected)
  assert.deepEqual(group.map(r=>r.body.id).sort(),[id,...expected].sort())
  for(const receipt of group)assert.deepEqual(receipt,items.find(item=>item.id===receipt.body.id)?.receipt)
  for(const key of expected)assert.equal(recordID(chunks[key]),key)
  await details.click()
}

async function checkFolder(page:Page){
  for(const name of folderFiles.keys())await selection(page,name).check()
  const [zip]=await Promise.all([page.waitForEvent('download'),click(page,'Download')])
  assert.match(zip.suggestedFilename(),/\.zip$/i)
  // Independent ZIP reader, no extraction of browser-provided paths.
  const archive=await zip.path()
  const files=Bun.spawnSync(['unzip','-Z1',archive],{stdin:'ignore'})
  assert(files.success)
  assert.deepEqual(files.stdout.toString().trim().split('\n').sort(),[...folderFiles.keys()].sort())
  for(const [name,expected] of folderFiles){
    const actual=Bun.spawnSync(['unzip','-p',archive,name],{stdin:'ignore'})
    assert(actual.success&&actual.stdout.equals(expected),'incorrect ZIP file')
    await selection(page,name).uncheck()
  }
}

async function uploadFolder(page:Page,scope:Scope){
  await mkdir(join(root,folder,'nested'),{recursive:true})
  for(const [path,bytes] of folderFiles)await writeFile(join(root,path),bytes)
  // Drop the first reply after the server commits, then exercise the wallet's
  // retry. It must preserve both record IDs and the original signed receipts.
  let committed:RecordItem[]=[]
  await page.route('**'+batchPath,async route=>{
    const body=route.request().postData()!
    assert.ok(!secrets.some(s=>body.includes(s)))
    const response=await route.fetch({maxRedirects:0})
    assert.equal(response.status(),200)
    committed=(await response.json()).items
    await route.abort()
  },{times:1})
  await pick(page,'Add folder',join(root,folder))
  await button(page,'Retry upload').waitFor()
  assert.equal(committed.length,folderFiles.size)
  const before=await list(page)
  const result=await batch(page,()=>click(page,'Retry upload'),scope)
  assert.deepEqual(result.items,committed)
  assert.deepEqual(await list(page),before)
  for(const name of folderFiles.keys())await stored(page,name)
  return result
}

async function tamperDownload(page:Page,id:string){
  const url='**/api/dwn/read'
  let changed=false,downloaded=false
  const leaked=()=>{downloaded=true}
  page.on('download',leaked)
  await page.route(url,async route=>{
    const request=route.request().postDataJSON()
    if(request.id!==id&&!request.ids?.includes(id))return route.fallback()
    const response=await route.fetch({maxRedirects:0})
    const result=await response.json()
    const row=request.id===id?result:result.items.find((item:RecordItem)=>item.id===id)
    assert.ok(row)
    const bytes=Buffer.from(row.ciphertext,'base64url')
    bytes[bytes.length-1]^=1
    row.ciphertext=bytes.toString('base64url')
    changed=true
    await route.fulfill({response,json:result})
  })
  try{
    await selection(page,largeName).check()
    await click(page,'Download')
    await page.getByRole('alert').filter({hasText:/does not match its receipt/i}).waitFor()
    assert.ok(changed,'the browser must fetch and validate the encrypted chunk')
    assert.ok(!downloaded,'an altered record cannot produce a download')
  }finally{
    page.off('download',leaked)
    await page.unroute(url)
  }
}

try{
  const staticDir=join(root,'static')
  await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
  service=await launchLocal({port:0,binary,reuse:false,build:false,dataDir:join(root,'wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_STORAGE_MODE:'hosted',ZWEB_FREE_BYTES:String(freeBytes)}})
  assert.ok(service.owned)
  const {url}=service
  browser=await chromium.launch()
  const owner=await wallet(browser,url,'Private records test')
  const empty=await list(owner)
  assert.equal(empty.usedBytes,0)
  assert.equal(empty.storageMode,'hosted')
  assert.equal(empty.quotaBytes,freeBytes)
  assert.deepEqual(empty.items,[])
  assert.equal(empty.publicKeyJwk.kty,'AKP')
  assert.equal(empty.publicKeyJwk.alg,'ML-DSA-65')
  const {user:{id:account}}=await ok<{user:{id:string}}>(owner,'/api/session')
  const scope={account,origin:url,publicKeyJwk:empty.publicKeyJwk}

  await owner.getByRole('progressbar',{name:'Storage used'}).waitFor()
  const written=await batch(owner,()=>pick(owner,'Add files',[
    {name:filename,mimeType:'text/plain',buffer:input},
    {name:largeName,mimeType:'application/octet-stream',buffer:large}
  ]),scope)
  await stored(owner,filename)
  await stored(owner,largeName)
  const raw:string[]=written.request.write
  assert(raw.length>2,'larger than one record must be chunked')
  const initial=await list(owner)
  assert.equal(initial.items.length,raw.length)
  assert.deepEqual(initial.items.map(i=>i.id),written.ids)
  assert.equal(initial.usedBytes,written.items.reduce((n,item)=>n+item.bytes,0))
  const ids=[...written.ids].reverse()
  const read=await ok<{items:(RecordItem&{ciphertext:string})[]}>(owner,'/api/dwn/read',{ids})
  assert.deepEqual(read.items.map(i=>i.id),ids)
  for(const [index,item] of written.items.entries()){
    const {id,bytes}=item
    const record=read.items[ids.length-1-index]
    assert.ok(record.ciphertext===raw[index])
    const data=Buffer.from(record.ciphertext,'base64url')
    assert.equal(data.length,bytes)
    assert.equal(initial.items[index].prefix,data.subarray(0,8).toString('base64url'))
    assert.ok(!secrets.some(s=>data.includes(s)),'plaintext in stored record')
    assert.equal(recordID(record.ciphertext),id)
  }
  await checkExports(owner,initial.items,raw)
  const chunk=written.items.find(i=>i.bytes>100000)!
  assert(chunk)
  const signature=Buffer.from(chunk.receipt.signature,'base64url')
  signature[0]^=1
  await assert.rejects(verifyReceipt({...chunk,receipt:{...chunk.receipt,signature:signature.toString('base64url')}},scope))
  const {id}=chunk
  const inline=raw.find(v=>v.length<10000)!
  assert(inline)
  // Quota and all-or-nothing rollback on a late error.
  const small=Buffer.alloc(64,0x82).toString('base64url')
  const excess=Buffer.alloc(524288,0x91).toString('base64url')
  assert.equal((await approved(owner,batchPath,{write:[small,excess]})).status(),413)
  assert.equal((await approved(owner,batchPath,{write:[small,small]})).status(),422)
  const missing=await post(owner,'/api/dwn/read',{ids:[id,recordID(small)]})
  assert.equal(missing.status(),404)
  assert.ok(!(await missing.text()).includes('ciphertext'),'a partial read was returned')
  assert.equal((await approved(owner,batchPath,{delete:[id,recordID(small)]})).status(),404)
  const approvalId=await authorization(owner,batchPath,{write:[small]})
  assert.equal((await post(owner,batchPath,{delete:[id],approvalId})).status(),403)
  assert.equal((await post(owner,batchPath,{write:[small,inline],approvalId})).status(),403)
  assert.deepEqual(await list(owner),initial)

  const other=await wallet(browser,url,'Separate tenant test')
  assert.deepEqual((await list(other)).items,[])
  assert.equal((await post(other,'/api/dwn/read',{id})).status(),404)
  assert.equal((await post(other,'/api/dwn/read',{ids})).status(),404)
  assert.equal((await approved(other,batchPath,{delete:[id]})).status(),404)
  assert.equal((await post(owner,batchPath,{delete:[id]})).status(),403)
  assert.deepEqual(await list(owner),initial)

  await owner.bringToFront()
  const nested=await uploadFolder(owner,scope)
  await click(owner,'New note')
  await field(owner,'Title').fill(title)
  await field(owner,'Note').fill(note)
  const saved=await batch(owner,()=>click(owner,'Save note'),scope)
  await stored(owner,title)

  await click(owner,'Sign out')
  await field(owner,'Display name').waitFor()
  const signedOut=await owner.locator('body').innerText()
  assert.ok(!secrets.some(s=>signedOut.includes(s)),'the signed-out page leaked wallet data')
  assert.equal((await post(owner,'/api/dwn/read',{id})).status(),401)
  await click(owner,'Sign in with passkey')
  await owner.getByText('No organizations yet').waitFor()
  await storage(owner)
  await stored(owner,largeName)
  await tamperDownload(owner,id)

  await owner.reload()
  await storage(owner)
  await stored(owner,filename)
  await checkDownload(owner,filename,input)
  await checkDownload(owner,largeName,large)
  await checkFolder(owner)
  const filter=field(owner,'Search files and notes')
  await filter.fill(title)
  assert.equal(await selection(owner,filename).count(),0)
  await click(owner,title)
  await owner.getByText(note,{exact:true}).waitFor()
  await click(owner,'Close note')
  await filter.clear()
  await field(owner,'Select all').check()
  const before=await list(owner)
  await click(owner,'Delete')
  const removed=await batch(owner,()=>click(owner,'Confirm delete'),scope)
  const all=[...written.ids,...nested.ids,...saved.ids].sort()
  assert.deepEqual([...removed.ids].sort(),all)
  const changes=await list(owner,before.head)
  assert.equal(changes.usedBytes,0)
  assert.deepEqual(changes.items.map(i=>i.id).sort(),all)
  assert(changes.items.every(i=>i.deleted))
  assert.equal((await post(owner,'/api/dwn/read',{id})).status(),404)
  assert.equal((await approved(owner,batchPath,{write:[inline]})).status(),409)
  await replicas(browser,owner,staticDir)
  assert.deepEqual(errors,[])
  console.log('Verified passwordless encrypted file, folder and note batches, one approval per group, byte-exact downloads after reauthentication, receipts, tamper rejection, tenant isolation, atomic quota failures, deletion and fanout.')
}finally{
  try{await browser?.close()}
  finally{
    try{await service?.close()}
    finally{await rm(root,{recursive:true,force:true})}
  }
}
