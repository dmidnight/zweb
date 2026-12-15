// Only disposable local services and virtual authenticators.
// Requires a built console and debug Rust service.
import assert from 'node:assert/strict'
import {cp,mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Page} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'
import {verify,type Bundle} from '../packages/identity/index.ts'
import {unlock,type KeyFile} from '../packages/identity/kit.ts'
import {open,type Part} from '../packages/identity/wallet-archive.ts'
import {validateBackup,decodeSecret} from '../apps/console/src/wallet-backup.ts'
import {recover,type Share} from '../packages/identity/recovery.ts'

const root=await mkdtemp(join(tmpdir(),'w5-kel-'))
const keys=new WeakMap<Page,CryptoKey>()
const walletSecrets:string[]=[]
const errors:string[]=[]
const sent:string[]=[]
let other:LocalService|undefined,service:LocalService|undefined,browser:Browser|undefined
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
type Item={bundle:Bundle,published:boolean}
type Backup={profile:string,bundle:Bundle,key:KeyFile}

async function wallet(browser:Browser,url:string,name:string,withKit=false){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(20000)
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
  await page.goto(url+'/workspace/')
  await page.getByLabel('Display name').fill(name)
  await click(page,'Create workspace account')
  await page.getByText('No organizations yet').waitFor()
  if(withKit){
    // Prove that the user's own backup decrypts the active DID key, without
    // reading the browser's private key database or adding any test endpoint.
    await page.goto(url+'/workspace/#/security')
    await page.getByText('Set up account recovery',{exact:true}).click()
    await click(page,'Prepare recovery kit')
    const archive=await download<unknown>(page,'Download wallet-archive')
    const a=await download<Part>(page,'Download wallet-share-1')
    const b=await download<Part>(page,'Download wallet-share-3')
    const backup=validateBackup(await open(archive,[a,b]),url)
    const bytes=decodeSecret(backup.storage)
    try{keys.set(page,await crypto.subtle.importKey('raw',bytes,'AES-GCM',false,['decrypt']))}
    finally{bytes.fill(0)}
    walletSecrets.push(backup.storage,...a.pieces,...b.pieces)
  }
  await page.goto(url+'/workspace/#/identity')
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
  assert.equal(Buffer.from(input.proof,'base64url').byteLength,3309)
  assert.deepEqual(await list(page),[{bundle,published}])
  await page.locator('form.kel-setup').waitFor({state:'hidden'})
  return input
}
async function provision(page:Page,prior:Bundle|null,published:boolean,recovery=false){
  assert.equal(await page.locator('input[type=password]').count(),0)
  await click(page,'Continue')
  const backup=await download<Backup>(page,'Download DID backup')
  assert.deepEqual(Object.keys(backup).sort(),['bundle','key','profile'])
  assert.equal(backup.profile,'zweb.solo.backup/1')
  const {bundle,key}=backup
  assert.match(bundle.did,/^did:zweb:solo:I[A-P][A-Za-z0-9_-]{42}$/)
  assert.equal(bundle.profile,'zweb.solo/1')
  assert.equal(key.profile,'zweb.solo.keyfile/1')
  assert.equal(key.algorithm,'AES-256-GCM')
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
  const publicKey=state.document.verificationMethod[0].publicKeyJwk
  assert.equal(publicKey.alg,'ML-DSA-65')
  assert.equal(Buffer.from(publicKey.pub,'base64url').byteLength,1952)
  const current=await unlock(bundle,key,keys.get(page)!)
  const next=recover(bundle,shares)
  const secrets=[key.ciphertext,...shares.flatMap(s=>s.pieces)]
  for(const seed of [current,next]){
    secrets.push(Buffer.from(seed).toString('base64url'),Buffer.from(seed).toString('hex'))
    seed.fill(0)
  }
  await page.getByRole('checkbox',{name:/I saved the DID backup/}).check()
  const request=await save(page,bundle,published,recovery?null:previous)
  assert.deepEqual(JSON.parse(await field(page,'DID document JSON').innerText()),state.document)
  return {bundle,backup,shares,request,secrets}
}
async function shares(page:Page,files:Share[],separate=false){
  const picker=field(page,'Choose two recovery shares')
  const a=file(files[0],'share-a'),b=file(files[2],'share-b')
  if(!separate)return picker.setInputFiles([a,b])
  await picker.setInputFiles(a)
  await field(page,'Choose the second share').setInputFiles(b)
}
async function forgetCachedDIDKey(page:Page){
  await page.evaluate(()=>{
    for(const name of Object.keys(localStorage))if(name.startsWith('zweb.solo.encrypted/1/'))localStorage.removeItem(name)
  })
}

try{
  const staticDir=join(root,'static')
  await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
  service=await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet'),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir,ZWEB_NETWORK:'1',ZWEB_MODE:'server'}})
  assert.ok(service.owned)
  const {url}=service
  browser=await chromium.launch()
  const owner=await wallet(browser,url,'Portable wallet test',true)
  await click(owner,'Create portable DID')
  const first=await provision(owner,null,false)
  await click(owner,'Check resolution')
  await owner.getByText(/Verified locally/).first().waitFor()
  const mirror=url+'/kel/'+first.bundle.did.slice('did:zweb:solo:'.length)+'.json'
  assert.equal((await fetch(mirror)).status,404)
  await forgetCachedDIDKey(owner)
  await click(owner,'Import identity')
  const altered=structuredClone(first.backup)
  const cipher=altered.key.ciphertext
  altered.key.ciphertext=(cipher[0]==='A'?'B':'A')+cipher.slice(1)
  await field(owner,'DID backup').setInputFiles(file(altered,'altered'))
  await click(owner,'Continue')
  await owner.getByText(/This workspace cannot unlock the signing key/).waitFor()
  await field(owner,'DID backup').setInputFiles(file(first.backup,'backup'))
  await click(owner,'Continue')
  await save(owner,first.bundle,false,verify(first.bundle).head)
  await click(owner,'Publish mirror')
  await field(owner,'Use a DID backup instead (optional)').waitFor()
  assert.equal(await owner.locator('input[type=password]').count(),0)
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
  await remote.goto(other.url+'/workspace/#/network')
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
  const replacement=await wallet(browser,url,'Recovered wallet test',true)
  await click(replacement,'Import identity')
  await field(replacement,'DID backup').setInputFiles(file(second.backup,'foreign'))
  await click(replacement,'Continue')
  await replacement.getByText(/This workspace cannot unlock the signing key/).waitFor()
  assert.deepEqual(await list(replacement),[])
  await click(replacement,'Cancel')
  await click(replacement,'Recover identity')
  await field(replacement,'Public history or DID backup').setInputFiles(file(second.bundle,'history'))
  await shares(replacement,second.shares,true)
  const third=await provision(replacement,second.bundle,false,true)
  assert.equal((await fetch(mirror)).status,404)
  assert.deepEqual(await download(replacement,'Export history'),third.bundle)
  // The former account can still sign with its retired key and obtain fresh
  // passkey approval. It must not be able to restore the old mirror.
  await forgetCachedDIDKey(owner)
  await owner.reload()
  await click(owner,'Publish mirror')
  await field(owner,'DID backup').setInputFiles(file(second.backup,'key'))
  await click(owner,'Continue')
  const [stale]=await Promise.all([owner.waitForResponse('**/api/portable/save'),click(owner,'Save with passkey')])
  assert.equal(stale.status(),409)
  assert.equal((await fetch(mirror)).status,404)
  assert.deepEqual(await list(owner),[{bundle:second.bundle,published:false}])
  assert.deepEqual(await list(replacement),[{bundle:third.bundle,published:false}])
  const traffic=sent.join('\n')
  for(const value of [...walletSecrets,...first.secrets,...second.secrets,...third.secrets]){
    assert.ok(value&&!traffic.includes(value),'Private key material in wallet traffic')
  }
  assert.deepEqual(errors,[])
  console.log('Verified passwordless ML-DSA-65 inception, wallet backup, mirror publication, rotation, stale replay rejection and recovery to an independent wallet.')
}finally{
  try{await browser?.close()}
  finally{
    try{await other?.close();await service?.close()}
    finally{await rm(root,{recursive:true,force:true})}
  }
}
