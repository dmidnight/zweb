// A10 smoke tests. The only server reachable from this browser is our disposable loopback authority.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type Browser,type Locator,type Page} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'

// Requires a compiled Rust service and the built web console. Give the service
// only a fresh database directory and isolated sibling sockets and key stores.
const root=await mkdtemp(join(tmpdir(),'web5-keyboard-'))
const errors:string[]=[]
let app:LocalService|undefined,browser:Browser|undefined
try {
 // A concurrent console build must not change lazy chunk names mid-navigation.
 const staticDir=join(root,'static')
 await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
 app=await launchLocal({
  dataDir:join(root,'wallet'),port:0,reuse:false,build:false,
  env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir},
 })
 const {url}=app
 assert.ok(app.owned)
 browser=await chromium.launch()
 const page=await browser.newPage()
 page.setDefaultTimeout(6000)
 await page.route('**/*',r=>new URL(r.request().url()).origin===url?r.continue():r.abort())
 page.on('pageerror',e=>errors.push(e.message))
 const cdp=await page.context().newCDPSession(page)
 await cdp.send('WebAuthn.enable')
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
 async function tabTo(target:Locator){
  await target.waitFor()
  for(let i=0;i<100;i++){
   if(await target.evaluate(el=>el===document.activeElement))return
   await page.keyboard.press('Tab')
  }
  throw Error('Not reachable by keyboard: '+target)
 }
 async function activate(name:string,scope:Page|Locator=page){
  await tabTo(scope.getByRole('button',{name,exact:true}).first())
  await page.keyboard.press('Enter')
 }
 async function type(label:string,value:string){
  const target=page.getByLabel(label,{exact:true})
  await tabTo(target)
  await page.keyboard.type(value)
 }
 async function width(label:string){
  const bad=await page.evaluate(async()=>{
   await document.fonts.ready
   await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))
   if(document.documentElement.scrollWidth<=innerWidth+1)return null
   return [...document.querySelectorAll('body *')].filter(el=>el.getBoundingClientRect().right>innerWidth+1)
     .slice(-5).map(el=>el.tagName+'.'+el.className+': '+(el.textContent??'').slice(0,32))
  })
  if(bad)errors.push(label+' overflows: '+bad.join(', '))
 }
 await page.goto(url+'/workspace/')
 await type('Display name','Accessibility tester')
 await activate('Create workspace account')
 await activate('New organization')
 await type('Organization name','Keyboard navigation')
 await activate('Sign and create')
 await page.getByRole('button',{name:'Invite member'}).waitFor()
 const nav=page.locator('.w5-nav')
 const labels=await nav.locator('.w5-group button').allTextContents()
 assert.ok(labels.length>=18)
 for(const viewport of [{width:1280,height:840},{width:375,height:812}]){
  await page.setViewportSize(viewport)
  if(viewport.width<960){
   await activate('Navigation')
   await page.locator('.w5-nav button[aria-current=page]:focus').waitFor()
   await page.keyboard.press('Escape')
   await page.locator('button[aria-label="Navigation"][aria-expanded=false]:focus').waitFor()
  }
  for(const name of labels){
   if(viewport.width<960)await activate('Navigation')
   const previous=await page.locator('main h1').first().elementHandle()
   assert.ok(previous)
   await activate(name.trim(),nav)
   await previous.waitForElementState('hidden')
   await page.locator('main h1').first().waitFor()
   await width(viewport.width+' '+name)
   console.log(viewport.width,name)
  }
 }
 await activate('Navigation')
 await activate('Evidence',nav)
 await activate('Verify history')
 await page.locator('.ev-report').waitFor()
 assert.match(await page.locator('.ev-report').innerText(),/replayed/)
 const download=page.waitForEvent('download')
 await activate('Export JSON')
 assert.equal(await (await download).failure(),null)
 // Resolve a stale read last. It must not replace the newly selected organization.
 await page.setViewportSize({width:1280,height:840})
 await activate('My workspace',nav)
 await activate('New organization')
 await type('Organization name','Second workspace')
 await activate('Sign and create')
 await page.getByRole('button',{name:'Invite member'}).waitFor()
 await activate('My workspace',nav)
 let resume!:()=>void, notify!:()=>void
 const release=new Promise<void>(r=>{resume=r})
 const held=new Promise<void>((resolve,reject)=>{
  const deadline=setTimeout(()=>reject(Error('The first organization read did not arrive.')),10000)
  notify=()=>{clearTimeout(deadline);resolve()}
 })
 await page.route('**/api/org/read',async route=>{
  const response=await route.fetch()
  notify()
  await release
  await route.fulfill({response})
 },{times:1})
 const choose=async (name:string)=>{
  await tabTo(page.locator('.hub-line').filter({hasText:name}))
  await page.keyboard.press('Enter')
 }
 try{
  await Promise.all([choose('Keyboard navigation'),held])
  await choose('Second workspace')
  await page.getByRole('button',{name:'Invite member'}).waitFor()
  await page.locator('main').getByText('Second workspace',{exact:true}).first().waitFor()
 }finally{resume()}
 await page.waitForLoadState('networkidle')
 assert.doesNotMatch(await page.locator('body').innerText(),/Keyboard navigation/)
 await activate('Evidence',nav)
 await page.getByRole('button',{name:'Verify history'}).waitFor()
 assert.doesNotMatch(await page.locator('main').innerText(),/Keyboard navigation/)
 console.log('Verified keyboard export and delayed cross-organization response isolation')
 assert.deepEqual(errors,[])
}catch(error){
 if(errors.length)console.error(errors)
 throw error
}finally{
 try {await browser?.close()}
 finally {
  try {await app?.close()}
  finally {await rm(root,{recursive:true,force:true})}
 }
}
