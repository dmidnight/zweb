// Only a disposable, local authority and two independent virtual authenticators.
// Requires a built console and debug Rust service.
import assert from 'node:assert/strict'
import {cp,mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Page} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'
import {verify,type Bundle} from '../packages/identity/index.ts'
import {unlock} from '../packages/identity/kit.ts'
import {recover,type Share} from '../packages/identity/recovery.ts'

const root=await mkdtemp(join(tmpdir(),'w5-kel-'))
const passphrase=crypto.randomUUID()
const errors:string[]=[]
const sent:string[]=[]
let other:LocalService|undefined,service:LocalService|undefined,browser:Browser|undefined
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
type Item={bundle:Bundle,published:boolean}

async function wallet(browser:Browser,url:string,name:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(12000)
  await page.route('**/*',route=>{
    const req=route.request()
    const target=new URL(req.url())
    if(target.origin!==url){
      errors.push('Unexpected external request')
      return route.abort()
    }
    sent.push([req.url(),JSON.stringify(req.headers()),req.postData()].join('\n'))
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
  await page.goto(url+'/#/identity')
  await button(page,'Create portable DID').waitFor()
  assert.deepEqual(await list(page),[])
  return page
}
async function list(page:Page):Promise<Item[]>{
  const origin=new URL(page.url()).origin
  const res=await page.request.post(origin+'/api/portable/list',{headers:{Origin:origin},data:{}})
  assert.equal(res.status(),200)
  return (await res.json()).items
}
async function download<T>(page:Page,name:string):Promise<T>{
  const [file]=await Promise.all([page.waitForEvent('download'),click(page,name)])
  assert.match(file.suggestedFilename(),/\.json$/)
  return JSON.parse(await readFile(await file.path(),'utf8'))
}
function file(json:unknown,name:string){
  return {name:name+'.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(json))}
}
async function save(page:Page,bundle:Bundle,published:boolean,previous:string|null){
  const [response]=await Promise.all([page.waitForResponse('**/api/portable/save'),click(page,'Save with passkey')])
  assert.equal(response.status(),200,'Passkey-approved history save')
  const input=response.request().postDataJSON()
  assert.deepEqual(Object.keys(input).sort(),['approvalId','bundle','previous','proof','published'])
  assert.deepEqual(input.bundle,bundle)
  assert.equal(input.previous,previous)
  assert.equal(input.published,published)
  assert.deepEqual(await list(page),[{bundle,published}])
  await page.locator('form.kel-setup').waitFor({state:'hidden'})
  return input
}
async function provision(page:Page,prior:Bundle|null,published:boolean,recovery=false){
  await field(page,'Passphrase').fill(passphrase)
  await field(page,'Confirm passphrase').fill(passphrase)
  await click(page,'Continue')
  const bundle=await download<Bundle>(page,'Download public history')
  const key=await download<{ciphertext:string}>(page,'Download encrypted key')
  const shares:Share[]=[]
  for(const n of [1,2,3])shares.push(await download<Share>(page,'Download share '+n))
  assert.deepEqual(shares.map(s=>s.index),[1,2,3])
  const previous=prior?verify(prior).head:null
  const state=verify(bundle,previous??undefined)
  if(prior){
    assert.equal(bundle.did,prior.did)
    assert.deepEqual(bundle.events.slice(0,-1),prior.events)
    assert.notEqual(state.keys.at(-1),verify(prior).keys.at(-1))
  }
  assert.equal(state.version,(prior?.events.length??0)+1)
  const current=await unlock(bundle,key,passphrase)
  const next=recover(bundle,shares)
  const secrets=[key.ciphertext,...shares.flatMap(s=>s.pieces)]
  for(const seed of [current,next]){
    secrets.push(Buffer.from(seed).toString('base64url'),Buffer.from(seed).toString('hex'))
    seed.fill(0)
  }
  await page.getByRole('checkbox',{name:/I saved all five files/}).check()
  const request=await save(page,bundle,published,recovery?null:previous)
  return {bundle,key,shares,request,secrets}
}
async function shares(page:Page,files:Share[]){
  await field(page,'Recovery share A').setInputFiles(file(files[0],'share-a'))
  await field(page,'Recovery share B').setInputFiles(file(files[2],'share-b'))
}

try{
  const staticDir=join(root,'static')
  await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
  service=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_NETWORK:'1',ZWEB_MODE:'server'}})
  assert.ok(service.owned)
  const {url}=service
  browser=await chromium.launch()
  const owner=await wallet(browser,url,'Portable wallet test')
  await click(owner,'Create portable DID')
  const first=await provision(owner,null,false)
  await click(owner,'Check resolution')
  await owner.getByText(/Verified locally/).first().waitFor()
  const mirror=url+'/kel/'+first.bundle.did.slice('did:keri:'.length)+'.json'
  assert.equal((await fetch(mirror)).status,404)
  await click(owner,'Publish mirror')
  await field(owner,'Encrypted key file').setInputFiles(file(first.key,'key'))
  await field(owner,'Passphrase').fill(passphrase)
  await click(owner,'Continue')
  await save(owner,first.bundle,true,verify(first.bundle).head)
  assert.deepEqual(await (await fetch(mirror)).json(),first.bundle)
  async function status(page:Page,origin:string){
    const res=await page.request.post(origin+'/api/network/status',{headers:{Origin:origin},data:{}})
    assert.equal(res.status(),200)
    return res.json()
  }
  const node=await status(owner,url)
  assert.ok(node.enabled && node.addresses.length)
  assert.deepEqual(node.announced,[])
  await click(owner,'Announce to network')
  await button(owner,'Stop announcing').waitFor()
  assert.deepEqual((await status(owner,url)).announced,[first.bundle.did])
  other=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'peer','wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_NETWORK:'1',ZWEB_MODE:'server',ZWEB_BOOTSTRAP:node.addresses.find((v:string)=>v.includes('/tcp/'))}})
  const remote=await wallet(browser,other.url,'Independent resolver')
  await remote.goto(other.url+'/#/network')
  const poll=async(test:()=>Promise<boolean>)=>{
    for(let i=0;i<60;i++){if(await test())return;await Bun.sleep(150)}
    throw Error('Timed out waiting for local peers')
  }
  await poll(async()=> (await status(remote,other!.url)).connections>0)
  await field(remote,'Public DID').fill(first.bundle.did)
  await click(remote,'Resolve DID')
  await remote.getByText(/Verified locally/).first().waitFor()
  assert.deepEqual(await download(remote,'Export history'),first.bundle)
  await click(owner,'Rotate key')
  await shares(owner,first.shares)
  const second=await provision(owner,first.bundle,true)
  assert.deepEqual(await (await fetch(mirror)).json(),second.bundle)
  await poll(async()=>{
    const answer=await remote.request.post(other!.url+'/api/network/resolve',{headers:{Origin:other!.url},data:{did:first.bundle.did}})
    return answer.ok() && (await answer.json()).bundle.events.length===2
  })
  console.log('Verified opt-in peer discovery and rotation between two independent nodes.')
  const replay=await owner.request.post(url+'/api/portable/save',{headers:{Origin:url},data:first.request})
  assert.ok([403,409,422].includes(replay.status()),'Stale history must be rejected')
  assert.deepEqual(await list(owner),[{bundle:second.bundle,published:true}])
  const replacement=await wallet(browser,url,'Recovered wallet test')
  await click(replacement,'Recover identity')
  await field(replacement,'Public history file').setInputFiles(file(second.bundle,'history'))
  await shares(replacement,second.shares)
  const third=await provision(replacement,second.bundle,false,true)
  assert.equal((await fetch(mirror)).status,404)
  assert.deepEqual(await download(replacement,'Export history'),third.bundle)
  // The former account can still sign with its retired key and obtain fresh
  // passkey approval. It must not be able to restore the old mirror.
  await owner.reload()
  await click(owner,'Publish mirror')
  await field(owner,'Encrypted key file').setInputFiles(file(second.key,'key'))
  await field(owner,'Passphrase').fill(passphrase)
  await click(owner,'Continue')
  const [stale]=await Promise.all([owner.waitForResponse('**/api/portable/save'),click(owner,'Save with passkey')])
  assert.equal(stale.status(),409)
  assert.equal((await fetch(mirror)).status,404)
  assert.deepEqual(await list(owner),[{bundle:second.bundle,published:false}])
  assert.deepEqual(await list(replacement),[{bundle:third.bundle,published:false}])
  const traffic=sent.join('\n')
  for(const value of [passphrase,...first.secrets,...second.secrets,...third.secrets]){
    assert.ok(value&&!traffic.includes(value),'Private key material in wallet traffic')
  }
  assert.deepEqual(errors,[])
  console.log('Verified private inception, mirror publication, rotation, stale replay rejection and recovery to an independent wallet.')
}finally{
  try{await browser?.close()}
  finally{
    try{await other?.close();await service?.close()}
    finally{await rm(root,{recursive:true,force:true})}
  }
}
