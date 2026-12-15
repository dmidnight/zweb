// Run after building the console. Only the two disposable static clients
// listen on loopback. Neither helper has a wallet API or a persistent profile.
import assert from 'node:assert/strict'
import {join} from 'node:path'
import {isDeepStrictEqual} from 'node:util'
import {chromium,type Browser,type Page} from 'playwright'
import {verify} from '../packages/identity/index.ts'
import type {Archive,Part} from '../packages/identity/wallet-archive.ts'
import {authState,client,device} from './native-test.ts'

const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
const label=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const text=async(page:Page,name:string)=>(await label(page,name).textContent())?.trim()||''
const staticPaths=new Set(['/'])
for(const path of new Bun.Glob('**/*').scanSync({cwd:join(import.meta.dir,'../apps/console/dist'),onlyFiles:true})){
  staticPaths.add('/'+path)
}
const failures:string[]=[]

async function fresh(browser:Browser,url:string){
  const page=await device(browser,url)
  page.on('pageerror',error=>failures.push(error.name))
  // Allow only reads of actual build artifacts. Block uploads, arbitrary
  // URL parameters, hosted sign-in, relay and DWN traffic without logging
  // sensitive request data, even on failure.
  await page.context().route('**/*',route=>{
    const request=route.request()
    const target=new URL(request.url())
    const headers=request.headers()
    if(!['document','script','image','font','stylesheet'].includes(request.resourceType())||
       request.method()!=='GET'||target.origin!==url||!staticPaths.has(target.pathname)||
       target.search||target.username||target.password||request.postDataBuffer()||
       headers.authorization||headers.cookie){
      failures.push('Unexpected network request')
      return route.abort()
    }
    return route.continue()
  })
  await page.context().routeWebSocket('**/*',socket=>{
    failures.push('Unexpected WebSocket')
    void socket.close()
  })
  await page.goto(url)
  await button(page,'Create wallet').waitFor()
  await page.context().setOffline(true)
  assert.equal(await page.locator('input[type=password]').count(),0)
  return page
}

async function reopen(page:Page,entry:'Create wallet'|'Unlock wallet'){
  // The helper intentionally disables service workers. Allow the static
  // bootstrap again, then disconnect before handling any local operation.
  await page.context().setOffline(false)
  await page.reload()
  await button(page,entry).waitFor()
  await page.context().setOffline(true)
}

async function download(page:Page,name:string){
  const [file]=await Promise.all([page.waitForEvent('download'),click(page,name)])
  try{return await Bun.file(await file.path()).json()}
  finally{await file.delete()}
}

async function identity(page:Page,prior?:string){
  const did=await text(page,'Wallet DID')
  const head=await text(page,'Key history head')
  await page.getByText('Signed key history',{exact:true}).click()
  const history=verify(await download(page,'Export public history'),prior)
  await page.getByText('Signed key history',{exact:true}).click()
  assert.equal(did,history.did)
  assert.equal(head,history.head)
  assert.equal(history.version,prior?3:1)
  assert(isDeepStrictEqual(JSON.parse(await text(page,'DID document JSON')),history.document),
    'The displayed private DID document must match the signed history')
  assert.equal(await text(page,'Authorized devices'),'1')
  assert.equal(await page.locator('input[type=password]').count(),0)
  assert.equal((await page.context().cookies()).length,0)
  const {credentialId,creates,assertions}=authState(page)
  assert(credentialId&&creates===1&&assertions>0,'Expected verified local registration')
  await page.getByRole('link',{name:'Devices',exact:true}).click()
  const fingerprint=await text(page,'This device fingerprint')
  assert(/^[0-9a-f]{64}$/.test(fingerprint),'Missing authorized device fingerprint')
  assert.equal(await page.getByText('Administrator',{exact:true}).count(),1)
  await page.getByRole('link',{name:'DID & keys',exact:true}).click()
  await button(page,'Prepare recovery kit').waitFor()
  return {did,head,credentialId,fingerprint}
}

async function create(page:Page){
  await label(page,'Display name').fill('Offline '+crypto.randomUUID())
  await click(page,'Create wallet')
  return identity(page)
}

async function persisted(page:Page,previous:string,current:Awaited<ReturnType<typeof identity>>){
  const before=authState(page).assertions
  await reopen(page,'Unlock wallet')
  await click(page,'Unlock wallet')
  const unlocked=await identity(page,previous)
  assert(authState(page).assertions>before,'Unlock must require a fresh assertion')
  assert(unlocked.did===current.did&&unlocked.head===current.head&&
    unlocked.credentialId===current.credentialId&&unlocked.fingerprint===current.fingerprint,
    'Unlock changed the wallet, controller head or device')
}

async function kit(page:Page){
  const before=authState(page).assertions
  await click(page,'Prepare recovery kit')
  const archive:Archive=await download(page,'Download archive')
  const shares:Part[]=[]
  for(const n of [1,2,3]){
    const share:Part=await download(page,'Download share '+n)
    assert(share.index===n&&share.id===archive.id,'Mismatched share')
    shares.push(share)
  }
  assert(authState(page).assertions>before,'Export must require a fresh assertion')
  await click(page,'Close kit')
  await button(page,'Download archive').waitFor({state:'hidden'})
  return {archive,shares}
}

async function load(page:Page,archive:Archive,first:Part,second:Part){
  await click(page,'Restore wallet')
  const put=async(name:string,file:Archive|Part)=>label(page,name).setInputFiles({
    name:'recovery.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(file))
  })
  await put('Wallet archive',archive)
  await put('First share',first)
  await put('Second share',second)
  assert.equal(await page.locator('input[type=password]').count(),0)
  await click(page,'Open recovery kit')
}

async function reject(page:Page,archive:Archive,first:Part,second:Part){
  await load(page,archive,first,second)
  await page.getByRole('alert').waitFor()
  assert.equal(await button(page,'Confirm recovery').count(),0)
  assert.equal(authState(page).creates,0)
  await reopen(page,'Create wallet')
}

async function confirm(page:Page,name:string,acknowledgement:string){
  const check=label(page,acknowledgement)
  await check.waitFor()
  assert(!await check.isChecked()&&await button(page,name).isDisabled())
  await check.check()
  await click(page,name)
}

async function recovery(browser:Browser,from:string,to:string){
  const owner=await fresh(browser,from)
  const original=await create(owner)
  const {archive,shares}=await kit(owner)
  await owner.close()
  const target=await fresh(browser,to)
  await reject(target,archive,shares[0],shares[0])
  const ciphertext=(archive.ciphertext[0]==='A'?'B':'A')+archive.ciphertext.slice(1)
  await reject(target,{...archive,ciphertext},shares[0],shares[1])
  await load(target,archive,shares[0],shares[2])
  await target.getByText(original.did,{exact:true}).waitFor()
  await target.getByText(original.head,{exact:true}).waitFor()
  assert.equal(authState(target).creates,0)
  await confirm(target,'Confirm recovery','I verified the latest DID and head')
  const restored=await identity(target,original.head)
  assert(restored.did===original.did&&restored.head!==original.head,'Recovery did not advance the same DID')
  assert(restored.credentialId!==original.credentialId&&restored.fingerprint!==original.fingerprint,
    'Recovery must issue a new passkey and replace the device grant')
  // Even a valid quorum cannot overwrite a newer local profile or trigger
  // another enrollment. No second recovery is signed.
  await click(target,'Lock wallet')
  await load(target,archive,shares[1],shares[2])
  await target.getByRole('alert').filter({hasText:/already exists/}).waitFor()
  assert.equal(await button(target,'Confirm recovery').count(),0)
  assert.equal(authState(target).creates,1)
  await persisted(target,original.head,restored)
  await target.close()
}

// Use a different wallet so that this operation never creates a second
// branch of the recovered controller's history.
async function rotation(browser:Browser,url:string){
  const page=await fresh(browser,url)
  const original=await create(page)
  const before=authState(page).assertions
  await click(page,'Rotate controller')
  await page.getByText(original.fingerprint,{exact:true}).waitFor()
  await click(page,'Cancel')
  assert.equal(await text(page,'Key history head'),original.head)
  assert.equal(authState(page).assertions,before)
  await click(page,'Rotate controller')
  await confirm(page,'Confirm rotation','I verified the current device grants')
  await page.getByText(/Controller rotated\./).waitFor()
  assert(authState(page).assertions>before,'Rotation must require a fresh assertion')
  const rotated=await identity(page,original.head)
  assert(rotated.did===original.did&&rotated.head!==original.head,'Rotation did not advance the same DID')
  assert(rotated.credentialId===original.credentialId&&rotated.fingerprint===original.fingerprint,
    'Routine rotation must keep the authorized device')
  await persisted(page,original.head,rotated)
  await page.close()
}

const origins:Awaited<ReturnType<typeof client>>[]=[]
const browser=await chromium.launch()
try{
  origins.push(await client())
  origins.push(await client())
  assert.notEqual(origins[0].url,origins[1].url)
  await recovery(browser,origins[0].url,origins[1].url)
  await rotation(browser,origins[0].url)
  assert.deepEqual(failures,[])
  console.log('Controller rotation and two-share recovery passed with independent local passkeys and static assets only.')
}finally{
  await Promise.all([browser.close(),...origins.map(origin=>origin.close())])
}
