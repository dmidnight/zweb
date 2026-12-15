// Link independent browser profiles on a disposable loopback service. On
// macOS, --mac also runs the receiving profile with the desktop browser's
// app-window arguments. Both paths use only virtual platform authenticators.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type BrowserContext,type Page} from 'playwright'
import {browserPath,windowArgs} from '../apps/desktop/window.ts'
import {verifyApproval} from '../apps/verifier/passkey.ts'
import {hash} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'
import {assertLinkedKeyPersistence} from './test-device.ts'

const root=await mkdtemp(join(tmpdir(),'zweb-link-'))
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const profiles:BrowserContext[]=[],issues:string[]=[],posted:string[]=[],privateValues:string[]=[]
const prefix='/api/auth/link/'
const button=(p:Page,name:string)=>p.getByRole('button',{name,exact:true})
const click=(p:Page,name:string)=>button(p,name).click()
const field=(p:Page,name:string)=>p.getByLabel(name,{exact:true})
let service:LocalService|undefined
let url:string

async function device(name:string){
  const mac=name==='desktop'&&Bun.argv.includes('--mac')
  const profile=join(root,name)
  const context=await chromium.launchPersistentContext(profile,{
    serviceWorkers:'block',viewport:{width:1240,height:860},
    ...(mac?{executablePath:browserPath(),args:windowArgs(url,profile,undefined,true).filter(arg=>!arg.startsWith('--user-data-dir='))}:{})
  })
  profiles.push(context)
  const page=context.pages().find(p=>p.url()===url+'/workspace/')??context.pages()[0]??await context.newPage()
  page.setDefaultTimeout(20000)
  page.on('pageerror',error=>issues.push(error.name))
  page.on('download',()=>issues.push('Linking requested a download'))
  page.on('request',request=>{
    if(new URL(request.url()).pathname.startsWith('/api/auth/recover/'))issues.push('Recovery attempted')
    posted.push([request.url(),JSON.stringify(request.headers()),request.postData()].join('\n'))
  })
  await page.route('**/*',route=>{
    if(new URL(route.request().url()).origin===url)return route.continue()
    issues.push('Cross-origin request')
    return route.abort()
  })
  const cdp=await context.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
    protocol:'ctap2',transport:'internal',hasResidentKey:true,
    hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true
  }})
  await page.addInitScript(()=>{
    const create=navigator.credentials.create.bind(navigator.credentials)
    navigator.credentials.create=options=>{
      const key=options?.publicKey
      if(key)document.documentElement.dataset.selection=JSON.stringify(key.authenticatorSelection)
      return create(options)
    }
  })
  await page.goto(url+'/workspace/')
  await button(page,'Link this device').waitFor()
  assert.equal(await page.getByRole('link',{name:'Back to wallet'}).getAttribute('href'),'/')
  assert.equal(await button(page,'Create wallet').count(),0)
  assert.equal(await button(page,'Sign in with passkey').count(),0)
  assert.equal(await page.locator('input[type=password]').count(),0)
  return page
}

async function platform(p:Page){
  const selection=await p.evaluate(()=>JSON.parse(document.documentElement.dataset.selection!))
  assert.equal(selection.authenticatorAttachment,'platform')
  assert.equal(selection.userVerification,'required')
  assert.equal(selection.residentKey,'required')
}
// Inspect only the names of records created by this isolated exercise.
async function keys(p:Page){
  return p.evaluate(async()=>{
    const db=await new Promise<IDBDatabase>((resolve,reject)=>{
      const op=indexedDB.open('zweb.device/1',1)
      op.onsuccess=()=>resolve(op.result)
      op.onerror=()=>reject(op.error)
    })
    try{
      return await new Promise<string[]>((resolve,reject)=>{
        const op=db.transaction('keys').objectStore('keys').getAllKeys()
        op.onsuccess=()=>resolve(op.result.map(String).filter(key=>/^(signer|storage)\//.test(key)).sort())
        op.onerror=()=>reject(op.error)
      })
    }finally{db.close()}
  })
}
function api(p:Page,path:string,data:Record<string,unknown>={}){
  return p.request.post(url+path,{headers:{Origin:url},data})
}
async function denied(p:Page,action:string,channel:string){
  const response=await api(p,prefix+action,{channel})
  assert([400,401,403,404,409,410,422].includes(response.status()),'Wrong session or stale link accepted for '+action)
}
async function session(p:Page){
  const response=await api(p,'/api/session')
  assert(response.ok())
  return (await response.json()).user as {id:string,passkeys:number,devices:{fingerprint:string,deviceFingerprint:string,bindingFingerprint:string}[]}|null
}
async function security(p:Page){
  await p.goto(url+'/workspace/#/security')
  await p.getByRole('heading',{name:'Workspace security'}).waitFor()
}
async function save(p:Page){
  const title=crypto.randomUUID(),note=crypto.randomUUID()
  privateValues.push(title,note)
  await p.goto(url+'/workspace/#/storage')
  await click(p,'New note')
  await field(p,'Title').fill(title)
  await field(p,'Note').fill(note)
  await click(p,'Save note')
  await p.getByText('Note saved.',{exact:true}).waitFor()
  return {title,note}
}
async function open(p:Page,file:{title:string,note:string}){
  await p.goto(url+'/workspace/#/storage')
  await p.getByText(file.title,{exact:true}).click()
  await p.getByText(file.note,{exact:true}).waitFor()
}
async function signIn(p:Page,id:string){
  await click(p,'Sign in with passkey')
  const error=p.getByRole('alert')
  await p.getByText('No organizations yet').or(error).first().waitFor()
  assert.equal(await error.count(),0,'Sign-in failed in a linked profile')
  assert.equal((await session(p))?.id,id)
}
async function reenter(p:Page,id:string){
  await security(p)
  await p.getByRole('main').getByRole('button',{name:'Sign out',exact:true}).click()
  await button(p,'Sign in with passkey').waitFor()
  await p.reload()
  await signIn(p,id)
}
async function offer(p:Page){
  await click(p,'Set up another device')
  const code=await field(p,'Link code').inputValue()
  assert(/^[\w-]{43}$/.test(code),'Invalid local link code')
  privateValues.push(code)
  return {code,channel:hash(['zweb.link.channel/1',url,code])}
}
async function pin(p:Page,id:string){
  return p.evaluate(account=>localStorage.getItem('zweb.storage.pin/'+account),id)
}
// Discard a real successful response once. A retry must send the same
// ciphertext and (for verify) reuse exactly the same device approval.
async function dropReply(p:Page,action:string){
  const attempts:string[]=[]
  await p.route('**'+prefix+action,async route=>{
    attempts.push(route.request().postData()!)
    if(attempts.length===1){
      const reply=await route.fetch()
      if(!reply.ok())issues.push('Unexpected '+action+' status '+reply.status())
      return route.abort('failed')
    }
    return route.continue()
  },{times:2})
  return ()=>{
    assert.equal(attempts.length,2,'Missing retry for '+action)
    assert(attempts[0]===attempts[1],'Changed '+action+' payload after lost reply')
  }
}
async function link(source:Page,target:Page,id:string,count:number,interrupt=false){
  const sourceKeys=await keys(source)
  await security(source)
  if(interrupt){
    const cancelled=await offer(source)
    await Promise.all([source.waitForResponse('**'+prefix+'cancel'),click(source,'Cancel linking')])
    await denied(target,'fetch',cancelled.channel)
  }
  const {code,channel}=await offer(source)
  await source.getByText(url+'/workspace/',{exact:true}).waitFor()
  await source.getByText('Workspace '+id.slice(0,8),{exact:true}).waitFor()
  for(const action of ['fetch','result'])await denied(source,action,channel)
  for(const action of ['review','cancel','finish'])await denied(target,action,channel)
  await denied(target,'fetch',hash(['zweb.link.channel/1',url,'unrelated']))
  const checkSubmit=interrupt?await dropReply(target,'submit'):undefined
  const checkVerify=interrupt?await dropReply(source,'verify'):undefined
  await click(target,'Link this device')
  await target.getByText(url+'/workspace/',{exact:true}).waitFor()
  await field(target,'Link code').fill(code)
  await click(target,'Continue')
  await target.getByText('Workspace '+id.slice(0,8),{exact:true}).waitFor()
  await click(target,'Create passkey')
  const number=(await field(target,'Comparison number').innerText()).replace(/\s/g,'')
  assert(/^\d{8}$/.test(number),'Missing comparison number')
  await platform(target)
  const match=field(source,'Comparison number')
  await match.fill(number==='00000000'?'11111111':'00000000')
  assert(await button(source,'Approve device').isDisabled())
  assert.equal((await session(source))?.passkeys,count-1)
  assert.equal(await session(target),null)
  assert.deepEqual(await keys(target),[])
  await match.fill(number)
  const approvals=posted.filter(body=>body.startsWith(url+'/api/auth/approve/verify\n')).length
  const [request]=await Promise.all([source.waitForRequest('**'+prefix+'verify'),click(source,'Approve device')])
  await button(source,'Done').waitFor()
  await button(target,'Sign in with passkey').waitFor()
  checkSubmit?.()
  checkVerify?.()
  assert.equal(posted.filter(body=>body.startsWith(url+'/api/auth/approve/verify\n')).length,approvals+1)
  assert.deepEqual(await keys(source),sourceKeys)
  const {packet,box}=request.postDataJSON()
  assert.equal(packet.response.authenticatorAttachment,'platform')
  assert.equal(packet.response.id,packet.assertion.id)
  assert.equal(Buffer.from(packet.recipient,'base64url').length,1184)
  assert(typeof box==='string' && box.length>1400)
  assert.deepEqual(await keys(target),['signer/'+packet.response.id,'storage/'+id])
  assert.equal(await session(target),null)
  const expected=await pin(source,id)
  assert(expected && /^sha256:[a-f0-9]{64}$/.test(expected))
  assert.equal(await pin(target,id),expected)
  await click(source,'Done')
  const [options]=await Promise.all([target.waitForRequest('**/api/auth/login/options'),signIn(target,id)])
  const scoped=options.postDataJSON()
  const digest=hash(['zweb.link.handle/1',id,packet.devicePublicKey]).slice('sha256:'.length)
  assert.equal(scoped.credentialId,packet.response.id)
  assert.equal(scoped.userHandle,Buffer.from(digest,'hex').toString('base64url'))
  const user=await session(source)
  assert(user && user.id===id && user.passkeys===count)
  for(const key of ['fingerprint','deviceFingerprint'] as const)
    assert.equal(new Set(user.devices.map(device=>device[key])).size,count)
  assert.deepEqual(await session(target),user)
  assert.equal((await (await api(target,'/api/auth/recovery/status')).json()).enabled,false)
  return user.devices[count-1].bindingFingerprint
}

try{
  const assets=join(root,'static')
  await cp(join(import.meta.dir,'../apps/console/dist'),assets,{recursive:true})
  service=await launchLocal({binary,port:0,reuse:false,build:false,dataDir:join(root,'wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:assets}})
  assert(service.owned)
  url=service.url
  const web=await device('web')
  await field(web,'Display name').fill('Link exercise')
  await click(web,'Create workspace account')
  await web.getByText('No organizations yet').waitFor()
  await platform(web)
  const enrolled=await session(web)
  assert(enrolled && enrolled.passkeys===1)
  const {id}=enrolled
  const original=await save(web)

  const desktop=await device('desktop')
  await link(web,desktop,id,2,true)
  await reenter(desktop,id)
  await open(desktop,original)
  const added=await save(desktop)
  await open(web,added)

  // A linked device can independently enroll another. Losing that device
  // later must leave both remaining profiles able to open the same data.
  const third=await device('third')
  await third.setViewportSize({width:390,height:800})
  const thirdBinding=await link(desktop,third,id,3)
  await open(third,original)
  const pending=hash(['zweb.link.channel/1',url,crypto.randomUUID()])
  assert((await api(desktop,prefix+'options',{channel:pending})).ok())
  await security(third)
  const passkeys=third.locator('.wl-device')
  await passkeys.nth(2).getByText('This browser or app',{exact:true}).waitFor()
  assert.equal(await passkeys.getByText('Another browser or app',{exact:true}).count(),2)
  assert.equal(await button(third,'Remove passkey 3').count(),0)
  await click(third,'Remove passkey 2')
  await click(third,'Remove and sign out')
  await button(third,'Sign in with passkey').waitFor()
  for(const p of [web,desktop,third])assert.equal((await api(p,'/api/dwn/list')).status(),401)
  await denied(third,'fetch',pending)
  await desktop.goto(url+'/workspace/')
  const [rejected]=await Promise.all([desktop.waitForResponse('**/api/auth/login/verify'),click(desktop,'Sign in with passkey')])
  assert.equal(rejected.status(),403)
  assert.equal(await session(desktop),null)
  await web.goto(url+'/workspace/')
  await signIn(web,id)
  await signIn(third,id)
  assert.equal((await session(web))?.passkeys,2)
  await open(web,original)
  await open(third,added)
  // Verify a linked device's approval independently against its pre-removal
  // enrollment binding and the exact signed command.
  await third.goto(url+'/workspace/#/home')
  await click(third,'New organization')
  const name='Linked approval'
  await field(third,'Organization name').fill(name)
  const path='/api/org/create'
  const [created]=await Promise.all([third.waitForResponse(url+path),click(third,'Sign and create')])
  assert(created.ok(),'Linked credential could not approve an organization')
  const proof=(await created.json()).book.events[0].body.proof
  await verifyApproval(proof,{origin:url,actor:id,actors:{[id]:[thirdBinding]},path,input:{name}})
  await assertLinkedKeyPersistence(await device('atomic'))
  assert.deepEqual(issues,[])
  for(const value of privateValues)assert(!posted.some(body=>body.includes(value)),'Plaintext note or link code left the device')
  console.log('Verified three independent passkeys and signing keys, private file access, lost responses and revoked device isolation.')
}finally{
  for(const context of profiles.reverse())await context.close()
  await service?.close()
  await rm(root,{recursive:true,force:true})
}
