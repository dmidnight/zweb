// Lost-device exercise. Requires a built browser console and debug backend.
import assert from 'node:assert/strict'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Page} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'
import {open,unlockStorage,type Part} from '../packages/identity/wallet-archive.ts'
import type {Recovery} from '../apps/console/src/account-recovery.ts'

const root=await mkdtemp(join(tmpdir(),'wallet-recovery-'))
let service:LocalService|undefined,browser:Browser|undefined
const posted:string[]=[],errors:string[]=[]
const secret=crypto.randomUUID(),password=crypto.randomUUID(),replacement=crypto.randomUUID()
const click=(p:Page,name:string)=>p.getByRole('button',{name,exact:true}).click()
const label=(p:Page,name:string)=>p.getByLabel(name,{exact:true})
const put=(p:Page,name:string,file:unknown)=>label(p,name).setInputFiles({name:'key.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(file))})
async function device(browser:Browser,url:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(12000)
  page.on('pageerror',e=>errors.push(e.name))
  await page.route('**/*',route=>{
    const req=route.request()
    if(new URL(req.url()).origin!==url){errors.push('External traffic');return route.abort()}
    posted.push([req.url(),JSON.stringify(req.headers()),req.postData()].join('\n'))
    return route.continue()
  })
  const cdp=await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(url)
  return page
}
async function download(page:Page,name:string){
  const [file]=await Promise.all([page.waitForEvent('download'),click(page,'Download '+name)])
  return JSON.parse(await readFile(await file.path(),'utf8'))
}
async function enter(page:Page,password:string){
  await label(page,'New daily key passphrase').fill(password)
  await label(page,'Repeat daily key passphrase').fill(password)
}
async function unlock(page:Page,url:string,daily:unknown,password:string){
  await page.goto(url+'/#/storage')
  await click(page,'Unlock private vault')
  await put(page,'Daily key',daily)
  await label(page,'Daily key passphrase').fill(password)
  await click(page,'Unlock daily key')
  await label(page,'Private note').waitFor()
}
try{
  service=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet'),env:{PATH:process.env.PATH}})
  const {url}=service
  browser=await chromium.launch()
  const owner=await device(browser,url)
  await label(owner,'Display name').fill('Recovery exercise')
  await click(owner,'Create wallet')
  await owner.getByText('No organizations yet').waitFor()
  await owner.goto(url+'/#/identity')
  await click(owner,'Create portable DID')
  await label(owner,'Passphrase').fill(password)
  await label(owner,'Confirm passphrase').fill(password)
  await click(owner,'Continue')
  const history=await download(owner,'public history')
  await download(owner,'encrypted key')
  const didShares=[await download(owner,'share 1'),await download(owner,'share 2')]
  await download(owner,'share 3')
  await owner.getByRole('checkbox',{name:/I saved all five files/}).check()
  await click(owner,'Save with passkey')
  await owner.getByRole('button',{name:'Rotate key'}).waitFor()
  await owner.goto(url+'/#/security')
  await owner.getByText('Set up wallet recovery',{exact:true}).click()
  await enter(owner,password)
  await owner.locator('.recovery-kit select option').nth(1).waitFor({state:'attached'})
  await owner.locator('.recovery-kit select').selectOption(history.did)
  await put(owner,'First DID share',didShares[0])
  await put(owner,'Second DID share',didShares[1])
  await click(owner,'Prepare wallet kit')
  const daily=await download(owner,'daily-key'),archive=await download(owner,'wallet-archive')
  const shares:Part[]=[]
  for(const n of [1,2,3])shares.push(await download(owner,'wallet-share-'+n))
  const original=await open(archive,shares.slice(0,2)) as {account:Recovery,storage:string}
  const user=original.account.userId
  async function load(page:Page){
    await put(page,'Wallet archive',archive)
    await put(page,'First wallet share',shares[0])
    await put(page,'Second wallet share',shares[2])
  }
  await load(owner)
  await click(owner,'Verify and activate with passkey')
  await owner.getByText(/Wallet recovery enabled/).waitFor()
  await unlock(owner,url,daily,password)
  await label(owner,'Private title').fill('Disaster recovery')
  await label(owner,'Private note').fill(secret)
  await click(owner,'Encrypt and save privately')
  await owner.getByText(/Saved private record/).waitFor()
  const fresh=await device(browser,url)
  await click(fresh,'Recover with wallet kit')
  await load(fresh)
  await enter(fresh,replacement)
  await put(fresh,'Second wallet share',shares[0])
  await click(fresh,'Open wallet archive')
  await fresh.getByRole('alert').waitFor()
  await put(fresh,'Second wallet share',shares[2])
  await click(fresh,'Open wallet archive')
  const restored=await download(fresh,'daily-key')
  assert.equal(await unlockStorage(user,restored,replacement),original.storage)
  assert.deepEqual(await download(fresh,'history'),history)
  assert.deepEqual(await download(fresh,'did-share-1'),didShares[0])
  assert.deepEqual(await download(fresh,'did-share-2'),didShares[1])
  await click(fresh,'Replace all passkeys')
  await fresh.getByRole('heading',{name:'Wallet security'}).waitFor()
  await fresh.getByText('Set up wallet recovery',{exact:true}).waitFor()
  const request=(p:Page,path:string)=>p.request.post(url+path,{headers:{Origin:url},data:{}})
  assert.equal((await (await request(fresh,'/api/session')).json()).user.id,user)
  assert.equal((await (await request(fresh,'/api/auth/recovery/status')).json()).enabled,false)
  assert.equal((await request(owner,'/api/dwn/list')).status(),401)
  await fresh.getByText('Set up wallet recovery',{exact:true}).click()
  assert(await fresh.getByLabel('Keep my current daily key').isChecked())
  await put(fresh,'Current daily key',restored)
  await label(fresh,'Current daily key passphrase').fill(replacement)
  await enter(fresh,replacement)
  await click(fresh,'Prepare wallet kit')
  const dailyAgain=await download(fresh,'daily-key')
  assert.equal(await unlockStorage(user,dailyAgain,replacement),original.storage)
  const nextArchive=await download(fresh,'wallet-archive')
  const nextShares:Part[]=[]
  for(const n of [1,2,3])nextShares.push(await download(fresh,'wallet-share-'+n))
  await put(fresh,'Wallet archive',nextArchive)
  await put(fresh,'First wallet share',nextShares[1])
  await put(fresh,'Second wallet share',nextShares[2])
  await click(fresh,'Verify and activate with passkey')
  await fresh.getByText(/Wallet recovery enabled/).waitFor()
  await fresh.getByText('Disable account recovery',{exact:true}).click()
  await click(fresh,'Disable with passkey')
  await fresh.getByText('Account recovery disabled.',{exact:true}).waitFor()
  await unlock(fresh,url,dailyAgain,replacement)
  await click(fresh,'Open privately')
  await fresh.getByText(secret,{exact:true}).waitFor()
  assert.deepEqual(errors,[])
  for(const value of [secret,password,replacement,original.account.privateJwk.d!,original.storage,...shares.flatMap(s=>s.pieces),...didShares.flatMap(s=>s.pieces)]){
    assert(!posted.some(body=>body.includes(value)),'Private material left the browser')
  }
  console.log('Verified lost-device recovery, DID backup, new passkey, session revocation and encrypted private vault continuity.')
}finally{
  await browser?.close()
  await service?.close()
  await rm(root,{recursive:true,force:true})
}
