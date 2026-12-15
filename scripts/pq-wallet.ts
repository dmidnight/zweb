// Disposable localhost RP, virtual WebAuthn devices and offline Rust CLI keys.
// The witness directories are independent journals running on one test host.
import assert from 'node:assert/strict'
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium, type Browser, type Page} from 'playwright'
import {hash} from '../packages/kernel/index.ts'
import {seal} from '../packages/identity/wallet-archive.ts'
import {base64url,createRecovery,recoverySeed,type WalletBackup} from '../apps/console/src/wallet-backup.ts'
import {fixtureSigner} from './fixture-signature.ts'
import {browserProof} from './test-device.ts'
import {launchLocal, type LocalService} from './local.ts'

type Fields = Record<string, unknown>
type Proof = {key:string, signature:string}
type Checkpoint = {did:string, epoch:number, head:string}
type Wallet = {user:{id:string, witnessed?:Checkpoint & {threshold:number, network:string}} | null}
type Approval = {requestId:string, options:PublicKeyCredentialRequestOptionsJSON, witnessedIntent?:string}
type Recovery = {requestId:string, options:PublicKeyCredentialCreationOptionsJSON, revision:string, confirmation:string, witnessedIntent?:string}
const repo = join(import.meta.dir, '..')
const root = mkdtempSync(join(tmpdir(), 'zweb-witness-'))
const cli = join(repo, 'crates/authority/target/release/zweb-authority')
const binary = join(repo, 'backend/target', Bun.argv.includes('--optimized') ? 'release' : 'debug', 'web5')
const env = {PATH:process.env.PATH, HOME:root, TMPDIR:root}
const network = 'wallet-test'
const bindPath = '/api/auth/witnessed/verify'
const setPath = '/api/auth/recovery/set'
const digest = (path:string, fields:Fields) => hash(['web5.command.v1', path, fields])
const launch = (port=0,strict=false) => launchLocal({port, binary, reuse:false, build:false, dataDir:join(root,'wallet'),
  env:{...env,...(strict?{ZWEB_REQUIRE_WITNESSES:'1'}:{}),ZWEB_NETWORK:'1',ZWEB_MODE:'server',ZWEB_MDNS:'0',ZWEB_LISTEN:'/ip4/127.0.0.1/tcp/0',
    ZWEB_BOOTSTRAP:'',ZWEB_EXTERNAL:'',ZWEB_OVERLAY:'witness-test'}})
let service:LocalService|undefined, browser:Browser|undefined

function run(...args:string[]){
  const result = Bun.spawnSync([cli,...args], {cwd:root, env, stdin:'ignore', timeout:30000})
  assert(result.success, 'Authority '+args[0]+' failed. '+result.stderr.toString())
  return result.stdout.toString()
}
function file(bytes:string){
  const path = join(root,crypto.randomUUID()+'.json')
  writeFileSync(path, bytes, {mode:0o600, flag:'wx'})
  return path
}
function holders(n:number, threshold:number){
  const keys = Array.from({length:n}, () => join(root,crypto.randomUUID()+'.key'))
  const quorum = file(run('quorum',String(threshold),...keys.map(key=>file(run('keygen',key)))))
  return {keys,quorum}
}
function sign(key:string, intent:string):Proof {
  return JSON.parse(run('sign',key,file(intent)))
}
function ceremony(){
  const first = holders(1,1), successor = holders(1,1), recovery = holders(2,2)
  const witnesses = holders(4,3), journals = witnesses.keys.map(key=>{
    const path = key+'.journal'
    mkdirSync(path,{mode:0o700})
    return path
  })
  function finalize(intent:string, signers:string[], prior?:{pin:Checkpoint, path:string}){
    const pin:Checkpoint = JSON.parse(run('checkpoint',intent))
    const evidence = prior ? [prior.pin.did,prior.pin.head,prior.path] : []
    const signatures = signers.map(key=>file(run('sign',key,intent,...evidence)))
    const candidate = file(run('candidate',prior?.path??'-',intent,...signatures))
    const seals = witnesses.keys.slice(0,3).map((key,i)=>
      file(run('witness',key,journals[i],network,pin.did,candidate)))
    const history = run('finalize',network,pin.did,prior?.pin.head??'-',candidate,...seals)
    const path = file(history)
    const resolved = JSON.parse(run('history',network,pin.did,pin.head,path))
    assert.deepEqual(resolved.checkpoint,pin)
    return {path,pin,request:{history:JSON.parse(history),did:pin.did,head:pin.head,network}}
  }
  const start = file(run('incept',network,first.quorum,successor.quorum,recovery.quorum,witnesses.quorum))
  const inception = finalize(start,[...first.keys,...recovery.keys])
  function rotate(){
    const next = holders(1,1)
    const intent = file(run('rotate',network,inception.pin.did,inception.pin.head,inception.path,
      successor.quorum,next.quorum,recovery.quorum,witnesses.quorum))
    return finalize(intent,[...first.keys,...successor.keys],inception)
  }
  function recover(prior:ReturnType<typeof rotate>){
    const fresh = holders(1,1), next = holders(1,1)
    const intent = file(run('recover',network,prior.pin.did,prior.pin.head,prior.path,
      fresh.quorum,next.quorum,recovery.quorum,witnesses.quorum))
    return {key:fresh.keys[0],event:finalize(intent,[...fresh.keys,...recovery.keys],prior)}
  }
  return {inception, rotate, recover, current:first.keys[0], next:successor.keys[0]}
}

// A rejected test must fail at the RP. A transport error or a 5xx is not a pass.
async function post<T=unknown>(page:Page,path:string,data:Fields={},reject=false):Promise<T>{
  const origin = new URL(page.url()).origin
  const response = await page.request.post(origin+path,{data,headers:{Origin:origin},maxRedirects:0,timeout:15000})
  try {
    const result = await response.json()
    if(reject) assert.equal(response.status(),403,path+' must fail authorization')
    else assert.equal(response.status(),200,path+' '+String(result.error??''))
    return result
  } finally {await response.dispose()}
}
async function device(browser:Browser,origin:string){
  const page = await browser.newPage({serviceWorkers:'block'})
  await page.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort())
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(origin+'/workspace/')
  return page
}
async function assertion(page:Page,options:PublicKeyCredentialRequestOptionsJSON){
  return page.evaluate(async opts=>(await navigator.credentials.get({
    publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),options)
}
async function approval(page:Page,action:string,bindingRequest?:Fields){
  const {options,requestId,witnessedIntent} = await post<Approval>(page,'/api/auth/approve/options',{digest:action,bindingRequest})
  const response=await assertion(page,options)
  const device=await browserProof(page,'approve',requestId,options.challenge,response)
  return {payload:{requestId,response,...device},witnessedIntent}
}
async function approve(page:Page,action:string,key?:string,bindingRequest?:Fields){
  const {payload,witnessedIntent} = await approval(page,action,bindingRequest)
  assert.equal(!!witnessedIntent,!!key)
  const signed = key && witnessedIntent ? {witnessedProofs:[sign(key,witnessedIntent)]} : {}
  const {approvalId} = await post<{approvalId:string}>(page,'/api/auth/approve/verify',{...payload,...signed})
  assert(approvalId)
  return approvalId
}
type Event = ReturnType<typeof ceremony>['inception']
async function uploadProof(page:Page,name:string,key:string,head:string){
  const dialog = page.getByRole('dialog',{name})
  const [download] = await Promise.all([page.waitForEvent('download'),
    dialog.getByRole('button',{name:'Download intent'}).click()])
  const intent = readFileSync(await download.path(),'utf8')
  assert.equal(JSON.parse(intent).body.head,head)
  await dialog.getByLabel('Public proof files').setInputFiles(file(run('sign',key,file(intent))))
  await dialog.getByRole('button',{name:'Continue with proofs'}).click()
}
async function enroll(page:Page,event:Event,key:string){
  await page.goto(new URL('/workspace/#/security',page.url()).href)
  const security = page.locator('.witnessed-security')
  await security.getByText('Connect a signing group',{exact:true}).click()
  await security.getByLabel('Public history file').setInputFiles(event.path)
  await security.getByText(event.pin.did,{exact:true}).waitFor()
  await security.getByText(event.pin.head,{exact:true}).waitFor()
  await security.getByRole('checkbox',{name:/I compared the DID/}).check()
  await security.getByRole('button',{name:'Review and sign'}).click()
  await uploadProof(page,'Authorize this signing group',key,event.pin.head)
  await security.getByText('Active',{exact:true}).waitFor()
  assert.deepEqual((await post<Wallet>(page,'/api/session')).user?.witnessed,{...event.pin,network,threshold:1})
}
async function bind(page:Page,event:Event,key:string,old?:string){
  const {intent,requestId} = await post<{intent:string, requestId:string}>(page,'/api/auth/witnessed/options',event.request)
  const body = {requestId,proofs:[sign(key,intent)]}
  // Only witnessed recovery may authorize a transition without the old signer.
  if (event.pin.epoch>1 && !old) {
    await post(page,'/api/auth/approve/options',{digest:hash(['wrong command']),bindingRequest:body},true)
  }
  const approvalId = await approve(page,digest(bindPath,body),old,body)
  await post(page,bindPath,{...body,approvalId})
  await post(page,bindPath,{...body,approvalId},true)
  assert.deepEqual((await post<Wallet>(page,'/api/session')).user?.witnessed,{...event.pin,network,threshold:1})
}

async function publicLocatorUI(page:Page,event:Event,key:string){
  const section=page.locator('.witnessed-discovery')
  const button=(name:string)=>section.getByRole('button',{name,exact:true})
  const status=()=>post<{active:boolean,enabled:boolean,checkpoint:Checkpoint}>(page,'/api/network/witnessed/status')
  await section.getByText('Not advertised',{exact:true}).waitFor()
  assert.equal((await status()).enabled,false)
  await section.getByText('Advertise this identity',{exact:true}).click()
  await section.getByLabel('History to publish').setInputFiles(event.path)
  assert(await button('Review public locator').isDisabled())
  await section.getByRole('checkbox',{name:/I want to make/}).check()
  await button('Review public locator').click()
  await uploadProof(page,'Sign the public locator',key,event.pin.head)
  await page.getByRole('dialog',{name:'Approve this workspace action'}).waitFor()
  assert.equal((await status()).enabled,false)
  await uploadProof(page,'Approve this workspace action',key,event.pin.head)
  await section.getByText(/Public locator active/).waitFor()
  const active=await status()
  assert(active.active)
  assert.deepEqual(active.checkpoint,event.pin)
  await button('Withdraw locator').click()
  await uploadProof(page,'Approve this workspace action',key,event.pin.head)
  await section.getByText('Not advertised',{exact:true}).waitFor()
  assert.equal((await status()).enabled,false)
}

async function publication(page:Page,event:Event,key:string){
  const prefix = '/api/network/witnessed/'
  const status = () => post<{active:boolean,enabled:boolean,checkpoint:Checkpoint}>(page,prefix+'status')
  const {intent} = await post<{intent:string}>(page,prefix+'options')
  const {issued,expires,purpose} = JSON.parse(intent)
  assert.equal(purpose,'discovery.announce')
  const share = {history:event.request.history,advertisement:{issued,expires,proofs:[sign(key,intent)]}}
  const publish = prefix+'publish'
  await post(page,publish,{...share,approvalId:await approve(page,digest(publish,share),key)})
  const active = await status()
  assert(active.active)
  assert.deepEqual(active.checkpoint,event.pin)
  const withdraw = prefix+'withdraw'
  const target = {did:event.pin.did,head:event.pin.head}
  await post(page,withdraw,{...target,approvalId:await approve(page,digest(withdraw,target),key)})
  assert.equal((await status()).enabled,false)
}

async function recoverWithKit(page:Page,payload:WalletBackup,reset:{event:Event,key:string}){
  const {archive,shares} = await seal(payload)
  const click = (name:string)=>page.getByRole('button',{name,exact:true}).click()
  const label = (name:string)=>page.getByLabel(name,{exact:true})
  await click('Recover with account kit')
  await label('Recovery archive').setInputFiles(file(JSON.stringify(archive)))
  await label('First recovery share').setInputFiles(file(JSON.stringify(shares[0])))
  await label('Second recovery share').setInputFiles(file(JSON.stringify(shares[2])))
  await click('Open recovery archive')
  await click('Replace all passkeys')
  const dialog = page.getByRole('dialog',{name:'Who will approve your recovery?'})
  await dialog.getByText('Lost access to your signing keys?',{exact:true}).click()
  await dialog.getByLabel('Public recovery history').setInputFiles(reset.event.path)
  await dialog.getByText(reset.event.pin.head,{exact:true}).waitFor()
  await dialog.getByRole('checkbox',{name:/I compared the DID/}).check()
  await click('Use replacement signers')
  await uploadProof(page,'Authorize passkey replacement',reset.key,reset.event.pin.head)
  await page.getByRole('heading',{name:'Workspace security'}).waitFor()
}

try {
  const {inception,rotate,recover,current,next} = ceremony()
  service = await launch()
  const {url} = service
  browser = await chromium.launch()
  const owner = await device(browser,url)
  await owner.getByLabel('Display name').fill('Signing group test')
  await owner.getByRole('button',{name:'Create workspace account',exact:true}).click()
  await owner.getByText('No organizations yet').waitFor()
  const user = (await post<Wallet>(owner,'/api/session')).user
  assert(user && !user.witnessed)
  let recovery = fixtureSigner()
  const {revision} = await post<{revision:string|null}>(owner,'/api/auth/recovery/status')
  const enrollment = {revision,publicKey:recovery.publicKey,
    proof:recovery.sign(['zweb.recovery.enroll.v2',url,user.id,revision,recovery.publicKey])}
  const action = digest(setPath,enrollment)
  const verifyPath = '/api/auth/approve/verify'
  // Even without any offline signing group, a passkey alone cannot authorize a command.
  const {payload:{requestId,response}}=await approval(owner,action)
  await post(owner,verifyPath,{requestId,response},true)
  const stale = await approve(owner,action)
  await service.close()
  service = await launch(Number(new URL(url).port),true)
  assert.equal(service.url,url)
  await post(owner,'/api/auth/approve/options',{digest:action},true)
  await enroll(owner,inception,current)
  await publicLocatorUI(owner,inception,current)
  await publication(owner,inception,current)
  await post(owner,setPath,{...enrollment,approvalId:stale},true)
  assert.equal((await post<{enabled:boolean}>(owner,'/api/auth/recovery/status')).enabled,false)

  const missing = await approval(owner,action)
  assert(missing.witnessedIntent)
  await post(owner,verifyPath,missing.payload,true)
  // A valid offline quorum also cannot substitute for the enrolled device signature.
  const incomplete = await approval(owner,action)
  assert(incomplete.witnessedIntent)
  await post(owner,verifyPath,{...incomplete.payload,deviceSignature:undefined,
    witnessedProofs:[sign(current,incomplete.witnessedIntent)]},true)
  // Repeat the same command digest, changing only the request challenge or the first or last byte of the signature.
  const previous = sign(current,missing.witnessedIntent)
  for (const offset of [-1,0,6617]){
    const {payload,witnessedIntent} = await approval(owner,action)
    assert(witnessedIntent)
    const proof = offset<0 ? previous : sign(current,witnessedIntent)
    if(offset>=0) proof.signature=proof.signature.slice(0,offset)+(proof.signature[offset]==='0'?'1':'0')+proof.signature.slice(offset+1)
    await post(owner,verifyPath,{...payload,witnessedProofs:[proof]},true)
  }
  const beforeRotate = await approve(owner,action,current)
  const rotation = rotate()
  await bind(owner,rotation,next,current)
  await post(owner,setPath,{...enrollment,approvalId:beforeRotate},true)
  await post(owner,'/api/auth/witnessed/options',inception.request,true)
  await service.close()
  service = await launch(Number(new URL(url).port))
  assert.equal(service.url,url)
  assert.equal((await post<Wallet>(owner,'/api/session')).user?.witnessed?.head,rotation.pin.head)
  const old = await approval(owner,action)
  assert(old.witnessedIntent)
  await post(owner,verifyPath,{...old.payload,witnessedProofs:[sign(current,old.witnessedIntent)]},true)
  const accepted = await approval(owner,action)
  assert(accepted.witnessedIntent)
  const signed = {...accepted.payload,witnessedProofs:[sign(next,accepted.witnessedIntent)]}
  const {approvalId} = await post<{approvalId:string}>(owner,verifyPath,signed)
  await post(owner,verifyPath,signed,true)
  await post(owner,setPath,{...enrollment,approvalId})
  assert.equal((await post<{enabled:boolean}>(owner,'/api/auth/recovery/status')).enabled,true)

  // Account recovery material and a new device still need the bound group.
  async function replacement(page:Page){
    const {start} = await post<{start:string}>(page,'/api/auth/recover/start')
    const proof = recovery.sign(['zweb.recovery.start.v2',url,user!.id,start])
    const {options,requestId,revision,confirmation,witnessedIntent} =
      await post<Recovery>(page,'/api/auth/recover/options',{start,userId:user!.id,proof})
    assert(witnessedIntent)
    const response = await page.evaluate(async opts=>(await navigator.credentials.create({
      publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),options)
    const confirm = await assertion(page,{challenge:confirmation,rpId:'localhost',userVerification:'required',
      allowCredentials:[{type:'public-key',id:response.id}]})
    const device=await browserProof(page,'recover',requestId,options.challenge,response,user!.id)
    const signature = recovery.sign(['zweb.recovery.replace.v2',url,user!.id,revision,requestId,
      options.challenge,confirmation,response,confirm,device.devicePublicKey])
    return {requestId,response,assertion:confirm,signature,...device}
  }
  const rejected = await device(browser,url)
  await post(rejected,'/api/auth/recover/verify',await replacement(rejected),true)
  assert.equal((await post<Wallet>(owner,'/api/session')).user?.id,user.id)
  const fresh = await device(browser,url)
  const replacementRequest = await replacement(fresh)
  const {intent} = await post<{intent:string}>(fresh,'/api/auth/witnessed/recovery-intent',replacementRequest)
  await post(fresh,'/api/auth/recover/verify',{...replacementRequest,witnessedProofs:[sign(next,intent)]})
  const recovered = (await post<Wallet>(fresh,'/api/session')).user
  assert.equal(recovered?.id,user.id)
  assert.equal(recovered?.witnessed?.head,rotation.pin.head)
  assert.equal((await post<Wallet>(owner,'/api/session')).user,null)
  const restored = recover(rotation)
  await bind(fresh,restored.event,restored.key)
  await post(fresh,'/api/auth/witnessed/options',rotation.request,true)
  const add = hash(['web5.add-passkey.v1',user.id])
  const retired = await approval(fresh,add)
  assert(retired.witnessedIntent)
  await post(fresh,verifyPath,{...retired.payload,witnessedProofs:[sign(next,retired.witnessedIntent)]},true)
  await approve(fresh,add,restored.key)
  // Loss of both factors requires an independently witnessed successor.
  // A normal rotation or a prior checkpoint cannot open the recovery path.
  const kit = createRecovery(url,user.id,base64url(crypto.getRandomValues(new Uint8Array(32))))
  recovery = fixtureSigner(await recoverySeed(kit))
  const status = await post<{revision:string}>(fresh,'/api/auth/recovery/status')
  const setup = {revision:status.revision,publicKey:recovery.publicKey,
    proof:recovery.sign(['zweb.recovery.enroll.v2',url,user.id,status.revision,recovery.publicKey])}
  const reapproval = await approve(fresh,digest(setPath,setup),restored.key)
  await post(fresh,setPath,{...setup,approvalId:reapproval})
  const attempted = await device(browser,url)
  const request = await replacement(attempted)
  const reset = recover(restored.event)
  const recoveryPath = '/api/auth/witnessed/recovery-intent'
  await post(attempted,recoveryPath,{...request,recoveryHistory:rotation.request.history},true)
  const combined = {...request,recoveryHistory:reset.event.request.history}
  const pending = await post<{intent:string}>(attempted,recoveryPath,combined)
  assert.equal(JSON.parse(pending.intent).body.head,reset.event.pin.head)
  await post(attempted,'/api/auth/recover/verify',{...combined,witnessedProofs:[sign(restored.key,pending.intent)]},true)
  assert.equal((await post<Wallet>(fresh,'/api/session')).user?.witnessed?.head,restored.event.pin.head)
  const lost = await device(browser,url)
  await recoverWithKit(lost,kit,reset)
  const result = (await post<Wallet>(lost,'/api/session')).user
  assert.equal(result?.id,user.id)
  assert.equal(result?.witnessed?.head,reset.event.pin.head)
  assert.equal((await post<Wallet>(fresh,'/api/session')).user,null)
  console.log('ML-DSA-65 wallet passed witnessed enrollment, rotation and recovery, replay and invalid-signature rejection, restart, replacement passkey and session revocation.')
} finally {
  await browser?.close()
  await service?.close()
  rmSync(root,{recursive:true,force:true})
}
