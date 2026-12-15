// Disposable loopback wallet. Build both debug Rust and the console before running.
import assert from 'node:assert/strict'
import {cp,mkdtemp,readFile,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type Browser,type Page} from 'playwright'
import {fanout,recordID,encryptFile,decryptFile,type Scope,type Provider} from '../packages/dwn/index.ts'
import {hash} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'

const root=await mkdtemp(join(tmpdir(),'z-dwn-'))
const freeBytes=65536
const phrase=crypto.randomUUID()
const wrong=crypto.randomUUID()
const filename=crypto.randomUUID()+'.txt'
const payload='private record '+crypto.randomUUID()
const input=Buffer.from(payload)
const secrets=[phrase,wrong,filename,payload].flatMap(v=>[v,Buffer.from(v).toString('base64url'),Buffer.from(v).toString('hex')])
const errors:string[]=[]
let service:LocalService|undefined,browser:Browser|undefined
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
async function storage(page:Page){
  await page.goto(new URL(page.url()).origin+'/#/storage')
  await field(page,'Choose file').waitFor({state:'attached'})
}
async function wallet(browser:Browser,url:string,name:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(15000)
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
  return page.request.post(origin+path,{headers:{Origin:origin},data})
}
async function ok<T>(page:Page,path:string,body:Body={}):Promise<T>{
  const result=await post(page,path,body)
  assert.equal(result.status(),200,path)
  return result.json()
}
type Snapshot={items:{id:string,deleted:boolean,seq:number,bytes:number}[],usedBytes:number,quotaBytes:number,head:number}
const list=(page:Page,after=0)=>ok<Snapshot>(page,'/api/dwn/list',{after})

// Exercise server-side controls independently of the UI's own validation.
async function approved(page:Page,path:string,body:Body){
  const digest=hash(['web5.command.v1',path,body])
  const ticket=await ok<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>(page,'/api/auth/approve/options',{digest})
  const response=await page.evaluate(async opts=>(await navigator.credentials.get({
    publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
  const {approvalId}=await ok<{approvalId:string}>(page,'/api/auth/approve/verify',{requestId:ticket.requestId,response})
  return post(page,path,{...body,approvalId})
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
  const mirror=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'peer'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_FREE_BYTES:String(freeBytes)}})
  try{
    const secondary=await wallet(browser,mirror.url,'Independent provider test')
    const ciphertext=await encryptFile(filename,input,phrase)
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
      const reopened=await decryptFile(id,record.ciphertext,phrase)
      assert.equal(reopened.name,filename)
      assert.deepEqual(Buffer.from(reopened.bytes),input)
    }
    const fresh=await encryptFile(filename,input,phrase)
    const rid=recordID(fresh)
    const pending=await grant(secondary,rid,bytes)
    assert.equal((await approved(secondary,'/api/dwn/revoke',{id:rid})).status(),200)
    assert.equal((await deliver(pending,fresh)).status,403)
    assert.equal((await list(secondary)).usedBytes,bytes)
  }finally{await mirror.close()}
}
try{
  const staticDir=join(root,'static')
  await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
  service=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_FREE_BYTES:String(freeBytes)}})
  assert.ok(service.owned)
  const {url}=service
  browser=await chromium.launch()
  const owner=await wallet(browser,url,'Private records test')
  const empty=await list(owner)
  assert.equal(empty.usedBytes,0)
  assert.equal(empty.quotaBytes,freeBytes)
  assert.deepEqual(empty.items,[])
  await field(owner,'Choose file').setInputFiles({name:filename,mimeType:'text/plain',buffer:input})
  await field(owner,'Encryption passphrase').fill(phrase)
  await field(owner,'Confirm passphrase').fill(phrase)
  const [write]=await Promise.all([owner.waitForResponse('**/api/dwn/write'),click(owner,'Encrypt and upload')])
  assert.equal(write.status(),200)
  await owner.getByText('Encrypted record saved.',{exact:true}).waitFor()
  const request=write.request().postDataJSON()
  assert.deepEqual(Object.keys(request).sort(),['approvalId','ciphertext'])
  const {ciphertext}=request as {ciphertext:string}
  const data=Buffer.from(ciphertext,'base64url')
  assert.ok(data.length>input.length)
  for(const s of secrets)assert.ok(!data.includes(s),'Record contained an unencrypted value')
  const id='sha256:'+new Bun.CryptoHasher('sha256').update(data).digest('hex')
  const initial=await list(owner)
  assert.equal(initial.items.length,1)
  assert.equal(initial.items[0].id,id)
  assert.equal(initial.usedBytes,data.length)
  assert.equal((await ok<{ciphertext:string}>(owner,'/api/dwn/read',{id})).ciphertext,ciphertext)
  assert.equal((await approved(owner,'/api/dwn/write',{ciphertext})).status(),200)
  const excess=Buffer.alloc(freeBytes,0x91).toString('base64url')
  assert.equal((await approved(owner,'/api/dwn/write',{ciphertext:excess})).status(),413)
  assert.deepEqual(await list(owner),initial)

  const other=await wallet(browser,url,'Separate tenant test')
  assert.deepEqual((await list(other)).items,[])
  assert.equal((await post(other,'/api/dwn/read',{id})).status(),404)
  assert.equal((await approved(other,'/api/dwn/delete',{id})).status(),404)
  assert.equal((await post(owner,'/api/dwn/delete',{id})).status(),403)

  await click(owner,'Sign out')
  await field(owner,'Display name').waitFor()
  assert.equal((await post(owner,'/api/dwn/read',{id})).status(),401)
  await click(owner,'Sign in with passkey')
  await owner.getByText('No organizations yet').waitFor()
  await storage(owner)
  assert.ok(!(await owner.locator('body').innerText()).includes(filename))
  await click(owner,'Download')
  await field(owner,'Decryption passphrase').fill(wrong)
  await click(owner,'Decrypt and download')
  await owner.getByText(/Unable to decrypt/).first().waitFor()
  await owner.reload()
  await click(owner,'Download')
  await field(owner,'Decryption passphrase').fill(phrase)
  const [download]=await Promise.all([owner.waitForEvent('download'),click(owner,'Decrypt and download')])
  assert.equal(download.suggestedFilename(),filename)
  assert.deepEqual(await readFile(await download.path()),input)

  await click(owner,'Delete')
  const [removed]=await Promise.all([owner.waitForResponse('**/api/dwn/delete'),click(owner,'Confirm deletion')])
  assert.equal(removed.status(),200)
  const changes=await list(owner,initial.head)
  assert.equal(changes.usedBytes,0)
  assert.equal(changes.items.length,1)
  assert.equal(changes.items[0].deleted,true)
  assert.equal(changes.items[0].id,id)
  assert.equal((await post(owner,'/api/dwn/read',{id})).status(),404)
  assert.equal((await approved(owner,'/api/dwn/write',{ciphertext})).status(),409)
  await replicas(browser,owner,staticDir)
  assert.deepEqual(errors,[])
  console.log('Verified client encryption, private requests, quota, idempotency, tenant isolation, download after reauthentication deletion sync, revocation and two-provider fanout.')
}finally{
  try{await browser?.close()}
  finally{
    try{await service?.close()}
    finally{await rm(root,{recursive:true,force:true})}
  }
}
