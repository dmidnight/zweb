// Run with Bun. Only isolated test wallets on a temporary database.
import {chromium,type Browser,type Page} from 'playwright'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import assert from 'node:assert/strict'
import type {Book} from '../packages/kernel/index.ts'
import type {LiveState} from '../packages/kernel/live.ts'
import {launchLocal} from './local.ts'
import {temporaryStack} from './test-stack.ts'

const dataDir=await mkdtemp(join(tmpdir(),'web5-joint-'))
const docker=process.argv.includes('--compose')
const instance=await (docker?temporaryStack():launchLocal({
  port:0,reuse:false,dataDir:join(dataDir,'wallet'),build:!process.argv.includes('--prebuilt'),
  env:{PATH:process.env.PATH,HOME:dataDir,TMPDIR:dataDir}
})).catch(async error=>{await rm(dataDir,{recursive:true,force:true});throw error})
let browser:Browser|undefined
const button=(p:Page,name:string)=>p.getByRole('button',{name,exact:true}).first()
const click=(p:Page,name:string)=>button(p,name).click()
const alert=(p:Page,msg:string)=>p.getByText(msg,{exact:true}).waitFor()
async function register(browser:Browser,i:number){
  const p=await browser.newPage()
  p.setDefaultTimeout(8000)
  await p.route('**/*',route=>new URL(route.request().url()).origin===instance.url?route.continue():route.abort())
  const cdp=await p.context().newCDPSession(p)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await p.goto(instance.url+'/workspace/')
  await p.getByLabel('Display name').fill('Founder '+i)
  await click(p,'Create workspace account')
  await click(p,'Found together')
  return p
}
try{
  browser=await chromium.launch()
  const group=await Promise.all([register(browser,1),register(browser,2),register(browser,3)])
  const [first]=group
  // Pin the actual enrolled credentials from each independent wallet session
  // before the proposal exists, instead of trusting keys from the export.
  const bindings=await Promise.all(group.map(p=>p.evaluate(async()=>{
    const res=await fetch('/api/session',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
    if(!res.ok)throw Error('No active wallet session.')
    const {user}:{user:{id:string,devices:{bindingFingerprint:string}[]}}=await res.json()
    if(!user?.id||user.devices.length!==1)throw Error('Unexpected signer registration')
    return [user.id,user.devices.map(d=>d.bindingFingerprint)] as const
  })))
  const actors=Object.fromEntries(bindings)
  assert.equal(Object.keys(actors).length,3)
  assert.equal(new Set(Object.values(actors).flat()).size,3)
  await click(first,'New proposal')
  await first.getByLabel('Organization name').fill('Joint founding test')
  await first.getByLabel('Mission',{exact:true}).fill('Provide independent reviews')
  await click(first,'Sign proposal')
  await alert(first,'Proposal recorded.')
  for(const [i,seat] of [[1,'board'],[2,'publisher']] as const){
    await first.getByLabel('Founding seat').selectOption(seat)
    await click(first,'Sign invitation')
    const code=await first.getByLabel('New invitation code').inputValue()
    await click(first,'Done')
    const p=group[i]
    await click(p,'Join founding')
    await p.getByLabel('Founding code').fill(code)
    await click(p,'Preview terms')
    await click(p,'Sign and accept seat')
    await alert(p,'Seat accepted. Review the updated roster before consenting.')
    await click(first,'Refresh agreements')
    await first.getByText('Founder '+(i+1),{exact:true}).first().waitFor()
  }
  for(const p of group){
    await click(p,'Refresh agreements')
    await p.getByRole('checkbox',{name:/I reviewed/}).check()
    await click(p,'Sign agreement')
    await alert(p,'Consent recorded.')
  }
  await click(first,'Refresh agreements')
  await first.getByRole('checkbox',{name:/I reviewed/}).check()
  await click(first,'Activate organization')
  await alert(first,'Organization formed.')
  const book:Book<LiveState>=await first.evaluate(async()=>{
    const post=async(path:string,input:Record<string,string>)=>fetch('/api/org/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)}).then(r=>r.json())
    const {items}=await post('list',{})
    return (await post('read',{realm:items[0].realm})).book
  })
  assert.equal(book.state.governance.formation.consents.length,3)
  const {verifyPasskeys}=await import('../apps/verifier/passkey.ts')
  const {hash}=await import('../packages/kernel/index.ts')
  const {replay}=await import('../packages/kernel/live.ts')
  assert.equal(replay(book,hash(book.publicKey),book.head).valid,true)
  await verifyPasskeys(book,instance.url,{actors})
  if('restart' in instance){
    assert.ok(book.witness,'Missing independent checkpoint')
    assert.ok(book.keyHistory,'Missing external signing key history')
    instance.restart()
    const restored=await first.evaluate(async realm=>{
      const r=await fetch('/api/org/read',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({realm})})
      return (await r.json()).book
    },book.realm)
    assert.deepEqual(restored,book)
    console.log('PostgreSQL restart verified with external signer and witness.')
  }
  console.log('Verified three isolated passkey wallets, invitations, unanimous formation, signed genesis and replay.')
}catch(e){
  for(const context of browser?.contexts()??[])for(const p of context.pages())
    console.error(await p.getByRole('alert').allInnerTexts())
  throw e
}finally{
  try{await browser?.close()}finally{
    try{await instance.close()}finally{await rm(dataDir,{recursive:true,force:true})}
  }
}
