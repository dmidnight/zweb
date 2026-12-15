// Lost-device exercise. Requires a built browser console and debug backend.
import assert from 'node:assert/strict'
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Page} from 'playwright'
import {extract} from './recovery-wallet-offline.ts'
import {launchLocal,type LocalService} from './local.ts'
import {open,seal,type Part} from '../packages/identity/wallet-archive.ts'
import {base64url,recoverySeed,validateBackup} from '../apps/console/src/wallet-backup.ts'

const root=await mkdtemp(join(tmpdir(),'wallet-recovery-'))
let service:LocalService|undefined,browser:Browser|undefined
const posted:string[]=[],errors:string[]=[]
const secret=crypto.randomUUID(),title=crypto.randomUUID()
const click=(p:Page,name:string)=>p.getByRole('button',{name,exact:true}).click()
const label=(p:Page,name:string)=>p.getByLabel(name,{exact:true})
const put=(p:Page,name:string,file:unknown)=>label(p,name).setInputFiles({name:'key.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(file))})
async function device(browser:Browser,url:string,transport:'internal'|'usb'='internal'){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(20000)
  page.on('pageerror',e=>errors.push(e.name))
  page.on('request',req=>posted.push([req.url(),JSON.stringify(req.headers()),req.postData()].join('\n')))
  await page.route('**/*',route=>{
    const req=route.request()
    if(new URL(req.url()).origin!==url){errors.push('External traffic');return route.abort()}
    return route.continue()
  })
  const cdp=await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport,hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  // Observe the actual browser API, including preferences added after the
  // server challenge was issued. Keep credentials and challenges out of logs.
  await page.addInitScript(()=>{
    const create=navigator.credentials.create.bind(navigator.credentials)
    navigator.credentials.create=options=>{
      const key=options?.publicKey
      if(key)document.documentElement.dataset.selection=JSON.stringify({
        ...key.authenticatorSelection,hints:Reflect.get(key,'hints')
      })
      return create(options)
    }
  })
  await page.goto(url+'/workspace/')
  await page.getByText(/Link this browser or app from a device/).waitFor()
  assert.equal(await page.getByRole('button',{name:'Sign in with passkey'}).count(),0)
  return page
}
async function register(page:Page,external=false){
  const choice=label(page,'Use a phone or security key instead')
  assert.equal(await choice.isChecked(),false)
  if(external)await choice.check()
  await label(page,'Display name').fill('Recovery exercise')
  const [posted]=await Promise.all([page.waitForRequest('**/api/auth/register/verify'),click(page,'Create workspace account')])
  await page.getByText('No organizations yet').waitFor()
  const chosen=external?'cross-platform':'platform'
  assert.equal(posted.postDataJSON().response.authenticatorAttachment,chosen)
  const selection=await page.evaluate(()=>JSON.parse(document.documentElement.dataset.selection!))
  assert.equal(selection.authenticatorAttachment,chosen)
  assert.equal(selection.userVerification,'required')
  assert.equal(selection.residentKey,'required')
  if(!external)assert.deepEqual(selection.hints,['client-device'])
}
async function download(page:Page,name:string){
  const [file]=await Promise.all([page.waitForEvent('download'),click(page,'Download '+name)])
  return JSON.parse(await readFile(await file.path(),'utf8'))
}
async function kit(page:Page){
  const archive=await download(page,'wallet-archive')
  const shares:Part[]=[]
  for(const n of [1,2,3])shares.push(await download(page,'wallet-share-'+n))
  const backup=validateBackup(await open(archive,shares.slice(0,2)),new URL(page.url()).origin)
  return {archive,shares,backup}
}
async function load(page:Page,{archive,shares}:{archive:unknown,shares:Part[]}){
  await put(page,'Recovery archive',archive)
  await put(page,'First recovery share',shares[0])
  await put(page,'Second recovery share',shares[2])
}
async function activate(page:Page){
  await click(page,'Verify and activate with passkey')
  await page.getByText(/Account recovery enabled/).waitFor()
}
async function noPassword(page:Page){
  assert.equal(await page.locator('input[type=password]').count(),0)
}
try{
  service=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet'),env:{PATH:process.env.PATH}})
  const {url}=service
  browser=await chromium.launch()
  const usb=await device(browser,url,'usb')
  await register(usb,true)
  await usb.goto(url+'/workspace/#/security')
  await usb.getByRole('main').getByRole('button',{name:'Sign out',exact:true}).click()
  await click(usb,'Sign in with passkey')
  await usb.getByText('No organizations yet').waitFor()
  await usb.close()
  const owner=await device(browser,url)
  await register(owner)
  // Files written before enrollment must use the same key as the recovery archive.
  await owner.goto(url+'/workspace/#/storage')
  await click(owner,'New note')
  await noPassword(owner)
  await label(owner,'Title').fill(title)
  await label(owner,'Note').fill(secret)
  await click(owner,'Save note')
  await owner.getByText('Note saved.',{exact:true}).waitFor()
  await owner.goto(url+'/workspace/#/security')
  await owner.getByText('Set up account recovery',{exact:true}).click()
  await noPassword(owner)
  await owner.route('**/api/auth/approve/verify',route=>route.fulfill({status:403,json:{error:'Declined'}}),{times:1})
  await click(owner,'Prepare recovery kit')
  await owner.getByText(/Could not prepare a kit/).waitFor()
  assert.equal(await owner.getByRole('button',{name:'Download wallet-archive'}).count(),0)
  await click(owner,'Prepare recovery kit')
  const original=await kit(owner)
  const user=original.backup.account.userId
  await load(owner,original)
  await activate(owner)

  const fresh=await device(browser,url)
  await click(fresh,'Recover with account kit')
  await noPassword(fresh)
  await load(fresh,original)
  await put(fresh,'Second recovery share',original.shares[0])
  await click(fresh,'Open recovery archive')
  await fresh.getByRole('alert').waitFor()
  // A genuine re-sealing with substituted storage material must not consume
  // the recovery authority, install a storage key or revoke the owner session.
  const changed=await seal({...original.backup,storage:base64url(crypto.getRandomValues(new Uint8Array(32)))})
  await load(fresh,changed)
  await click(fresh,'Open recovery archive')
  await click(fresh,'Replace all passkeys')
  await fresh.getByText(/Passkey replacement was not confirmed/).waitFor()
  await click(fresh,'Cancel')
  await click(fresh,'Recover with account kit')
  await load(fresh,original)
  await click(fresh,'Open recovery archive')
  await click(fresh,'Replace all passkeys')
  await fresh.getByRole('heading',{name:'Workspace security'}).waitFor()
  await fresh.getByText('Set up account recovery',{exact:true}).waitFor()
  const request=(p:Page,path:string)=>p.request.post(url+path,{headers:{Origin:url},data:{}})
  assert.equal((await (await request(fresh,'/api/session')).json()).user.id,user)
  assert.equal((await (await request(fresh,'/api/auth/recovery/status')).json()).enabled,false)
  assert.equal((await request(owner,'/api/dwn/list')).status(),401)

  await fresh.getByRole('main').getByRole('button',{name:'Sign out',exact:true}).click()
  await click(fresh,'Sign in with passkey')
  await fresh.getByText('No organizations yet').waitFor()
  await fresh.goto(url+'/workspace/#/security')
  await fresh.getByText('Set up account recovery',{exact:true}).click()
  await click(fresh,'Prepare recovery kit')
  const next=await kit(fresh)
  assert(next.backup.storage===original.backup.storage,'Recovered wallet changed the storage key')
  assert(next.backup.account.salt!==original.backup.account.salt,'Recovery entropy was reused')
  await load(fresh,next)
  await activate(fresh)
  await fresh.goto(url+'/workspace/#/storage')
  await fresh.getByText(title,{exact:true}).click()
  await fresh.getByText(secret,{exact:true}).waitFor()
  await noPassword(fresh)
  await label(fresh,'Details for '+title).click()
  const [exported]=await Promise.all([fresh.waitForEvent('download'),click(fresh,'Export ciphertext')])
  const materials=await Promise.all([original.archive,...original.shares.slice(0,2)].map(async(value,i)=>{
    const path=join(root,'kit-'+i+'.json')
    await writeFile(path,JSON.stringify(value),{mode:0o600,flag:'wx'})
    return path
  }))
  const recovered=join(root,'note.txt')
  await extract([...materials,await exported.path(),recovered])
  assert(await readFile(recovered,'utf8')===secret,'Offline recovery did not restore the original note')

  // The server commits and sends the new cookie but the body is lost before
  // the app saves the storage key. Finish locally without a second rebind.
  const interrupted=await device(browser,url)
  await click(interrupted,'Recover with account kit')
  await load(interrupted,next)
  await click(interrupted,'Open recovery archive')
  let committed=false
  await interrupted.route('**/api/auth/recover/verify',async route=>{
    const response=await route.fetch()
    committed=response.ok()
    await route.fulfill({response,status:503,json:{error:'Lost response'}})
  },{times:1})
  await click(interrupted,'Replace all passkeys')
  await interrupted.getByText(/Passkey replacement was not confirmed/).waitFor()
  assert(committed,'Recovery should have committed before the response was lost')
  await interrupted.reload()
  await interrupted.goto(url+'/workspace/#/security')
  await interrupted.getByText('Restore files from recovery kit',{exact:true}).waitFor()
  await load(interrupted,changed)
  await click(interrupted,'Restore storage key')
  await interrupted.getByText(/Could not verify or save/).waitFor()
  await load(interrupted,next)
  await click(interrupted,'Restore storage key')
  await interrupted.getByText(/Storage restored on this device/).waitFor()
  assert.equal((await (await request(interrupted,'/api/auth/recovery/status')).json()).enabled,false)
  await interrupted.getByText('Set up account recovery',{exact:true}).click()
  await click(interrupted,'Prepare recovery kit')
  const finalKit=await kit(interrupted)
  assert(finalKit.backup.storage===original.backup.storage,'Interrupted recovery changed the storage key')
  await load(interrupted,finalKit)
  await activate(interrupted)
  await interrupted.getByText('Disable account recovery',{exact:true}).click()
  await click(interrupted,'Disable with passkey')
  await interrupted.getByText('Account recovery disabled.',{exact:true}).waitFor()
  assert.deepEqual(errors,[])
  const sensitive=[title,secret,...changed.shares.flatMap(s=>s.pieces)]
  for(const {backup,shares} of [original,next,finalKit]){
    sensitive.push(backup.storage,backup.account.salt,base64url(await recoverySeed(backup)),...shares.flatMap(s=>s.pieces))
  }
  for(const value of sensitive)assert(!posted.some(body=>body.includes(value)),'Private material left the browser')
  console.log('Verified wallet recovery, ML-DSA key replacement, session revocation and private file continuity.')
}finally{
  await browser?.close()
  await service?.close()
  await rm(root,{recursive:true,force:true})
}
