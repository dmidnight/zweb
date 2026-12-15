import {chromium,webkit,type Page} from 'playwright'
import {cp,mkdtemp,rm,readFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createHash,createPublicKey,verify} from 'node:crypto'
import assert from 'node:assert/strict'
import {launchLocal} from './local.ts'
import {verifyIdentity} from './verify-identity.ts'
import {browserProof} from './test-device.ts'
import {verifyApproval} from '../apps/verifier/passkey.ts'

type Approval=Parameters<typeof verifyApproval>[0]
type DeviceProof=Pick<Approval,'requestId'|'devicePublicKey'|'deviceSignature'>
type RegistrationResponse={id:string,response:{publicKey:string}}
type Registration=RegistrationResponse & {actor:string,devicePublicKey:string,bindingFingerprint:string}
type History={
 realm:string,events:{body:{actor:string,proof:Approval}}[],
 state:{governance:{actors:unknown[]},cases:{items:unknown[]},work:{missions:unknown[]}}
}
type Order={id:string,status:string,required:{accepts:{payTo:string,extra:{dcxNonce:string}}[]},
 receipt?:{transaction:string,network:string,amount:string}}
type Vault={config:{asset:string},credentials:{id:string}[],orders:Order[]}
const digest=(input:string|Buffer)=>createHash('sha256').update(input).digest()
const decode=(bytes:string)=>Buffer.from(bytes,'base64url')
const signedRequests:string[]=[]
const signedApprovals=new Map<string,DeviceProof & {response:Approval['assertion']}>()
function checkDeviceProof(proof:DeviceProof){
 assert.ok(proof.requestId)
 for(const [encoded,length] of [[proof.devicePublicKey,1952],[proof.deviceSignature,3309]] as const){
  const bytes=decode(encoded)
  assert.equal(bytes.length,length)
  assert.equal(bytes.toString('base64url'),encoded)
 }
}
function observeCommands(page:Page){
 page.on('request',request=>{
  const path=new URL(request.url()).pathname
  if(path==='/api/auth/approve/verify'){
   const input=request.postDataJSON()
   signedApprovals.set(input.requestId,input)
   return
  }
  if(!['/api/org/create','/api/org/invite','/api/org/join'].includes(path))return
  const {approvalId,...fields}:Record<string,unknown>=request.postDataJSON()
  if(!approvalId)return
  const input=path==='/api/org/join'
   ?{tokenHash:'sha256:'+digest(JSON.stringify(fields.token)).toString('hex')}
   :Object.fromEntries(Object.keys(fields).sort().map(k=>[k,fields[k]]))
  signedRequests.push('sha256:'+digest(JSON.stringify(['web5.command.v1',path,input])).toString('hex'))
 })
}

// Trust only public keys captured at registration in each separate browser
// context. An export cannot substitute its own key to authorize a command.
async function verifyApprovals(book:History,origin:string,registrations:Registration[]){
 assert.equal(book.events.length,registrations.length)
 assert.equal(signedRequests.length,registrations.length)
 for(const [index,{body:{actor,proof}}] of book.events.entries()){
  const registration=registrations[index]!
  assert.equal(proof.type,'web5.approve.v1')
  assert.equal(actor,registration.actor)
  assert.equal(proof.userId,actor)
  assert.equal(proof.origin,origin)
  assert.equal(proof.rpID,'localhost')
  assert.equal(proof.credentialId,registration.id)
  assert.equal(proof.assertion.id,registration.id)
  checkDeviceProof(proof)
  const request=signedApprovals.get(proof.requestId)
  assert.ok(request,'An exported approval must match a browser request')
  assert.equal(proof.devicePublicKey,registration.devicePublicKey)
  assert.equal(proof.devicePublicKey,request.devicePublicKey)
  assert.equal(proof.deviceSignature,request.deviceSignature)
  assert.deepEqual(proof.assertion,request.response)
  const actors={[actor]:[registration.bindingFingerprint]}
  await verifyApproval(proof,{origin,actor,actors})
  assert.match(proof.digest,/^sha256:[a-f0-9]{64}$/)
  assert.equal(proof.digest,signedRequests[index])
  const challenge=digest(JSON.stringify([proof.type,actor,proof.digest,proof.nonce])).toString('base64url')
  assert.equal(proof.challenge,challenge)
  const {clientDataJSON,authenticatorData,signature}=proof.assertion.response
  const client=decode(clientDataJSON)
  const data:{challenge:string,origin:string,type:string}=JSON.parse(client.toString())
  assert.equal(data.type,'webauthn.get')
  assert.equal(data.origin,origin)
  assert.equal(data.challenge,challenge)
  const auth=decode(authenticatorData)
  assert.ok(auth.length>=37)
  assert.ok(auth.subarray(0,32).equals(digest('localhost')))
  assert.equal(auth[32]!&5,5)
  const key=createPublicKey({key:decode(registration.response.publicKey),format:'der',type:'spki'})
  assert.ok(verify('sha256',Buffer.concat([auth,digest(client)]),key,decode(signature)))
 }
}
async function register(page:Page,name:string):Promise<Registration>{
 observeCommands(page)
 const cdp=await page.context().newCDPSession(page)
 await cdp.send('WebAuthn.enable')
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
   hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
 await page.getByLabel('Display name').fill(name)
 const [result]=await Promise.all([
  page.waitForResponse('**/api/auth/register/verify'),
  page.getByRole('button',{name:'Create workspace account',exact:true}).click()
 ])
 await page.getByText('No organizations yet').waitFor()
 const payload:DeviceProof & {response:RegistrationResponse}=result.request().postDataJSON()
 assert.ok(payload.response.response.publicKey)
 checkDeviceProof(payload)
 const {user}=await result.json()
 assert.equal(user.devices.length,1)
 const {bindingFingerprint,deviceFingerprint}=user.devices[0]
 assert.equal(deviceFingerprint,'sha256:'+digest(decode(payload.devicePublicKey)).toString('hex'))
 assert.match(bindingFingerprint,/^sha256:[a-f0-9]{64}$/)
 return {...payload.response,actor:user.id,devicePublicKey:payload.devicePublicKey,bindingFingerprint}
}

type Identity={
 did:string,url:string,local:boolean,version:number,
 document:{id:string,verificationMethod:{id:string,controller:string,publicKeyJwk:Record<string,string>}[]},
 history:{version:number,kid:string,did:string,previous:string|null,publicKeyJwk:Record<string,string>,proof:string,successor:string|null}[]
}
async function readIdentity(page:Page){
 return page.evaluate(async()=>{
  const res=await fetch('/api/identity',{cache:'no-store'})
  if(!res.ok)throw Error('Identity read failed: '+res.status)
  return (await res.json() as {identity:Identity|null}).identity
 })
}
async function walletIdentity(page:Page,origin:string,post:(path:string,input:Record<string,unknown>)=>Promise<{status:number}>){
 const click=(name:string)=>page.getByRole('button',{name,exact:true}).click()
 const read=()=>readIdentity(page)
 assert.equal((await fetch(origin+'/api/identity')).status,401)
 assert.equal(await read(),null)
 await page.goto(origin+'/workspace/#/web-identity')
 const change=async(action:'create'|'rotate',version:number)=>{
  const path='/api/identity/'+action
  assert.equal((await post(path,{version})).status,403)
  await click(action==='create'?'Create DID':'Rotate key')
  const [options,response]=await Promise.all([
   page.waitForRequest('**/api/auth/approve/options'),
   page.waitForResponse(origin+path),
   click('Confirm with passkey')
  ])
  assert.equal(options.postDataJSON().digest,'sha256:'+digest(JSON.stringify(['web5.identity.v1',path,origin,version])).toString('hex'))
  assert.equal(response.status(),200)
  const input=response.request().postDataJSON()
  assert.equal(input.version,version)
  assert.ok(input.approvalId)
  const current=await read()
  assert.ok(current)
  assert.equal(current.version,version+1)
  assert.equal(current.local,true)
  assert.equal(current.history.length,current.version)
  assert.equal(current.document.id,current.did)
  const url=new URL(current.url)
  assert.equal(url.origin,origin)
  assert.match(url.pathname,/^\/identities\/[\w-]{43}\/did\.json$/)
  assert.equal(current.did,'did:web:'+url.host.replace(':','%3A')+':identities:'+url.pathname.split('/')[2])
  assert.equal(current.document.verificationMethod.length,1)
  const [key]=current.document.verificationMethod
  assert.equal(key.controller,current.did)
  assert.deepEqual(Object.keys(key.publicKeyJwk).sort(),['alg','kty','pub'])
  assert.equal(key.publicKeyJwk.kty,'AKP')
  assert.equal(key.publicKeyJwk.alg,'ML-DSA-65')
  assert.match(key.publicKeyJwk.pub,/^[A-Za-z0-9_-]{2603}$/)
  assert.deepEqual(current.history.at(-1)?.publicKeyJwk,key.publicKeyJwk)
  // Resolve outside the authenticated browser context. Never send the wallet cookie.
  const publicResponse=await fetch(current.url,{redirect:'error'})
  assert.equal(publicResponse.status,200)
  assert.equal(publicResponse.headers.get('access-control-allow-origin'),'*')
  assert.match(publicResponse.headers.get('content-type')??'',/^application\/did\+ld\+json/)
  const document=await publicResponse.json()
  assert.deepEqual(document,current.document)
  assert.deepEqual(Object.keys(document).sort(),['@context','assertionMethod','authentication','id','verificationMethod'])
  assert.doesNotMatch(JSON.stringify(document),/Passkey test|credentialId|userId|approvalId|privateKey|"priv":|"d":/)
  const json=page.locator('pre#identity-json')
  await json.filter({hasText:key.publicKeyJwk.pub}).waitFor({state:'attached'})
  assert.deepEqual(JSON.parse(await json.textContent()??''),document)
  const [check]=await Promise.all([page.waitForRequest(current.url),click('Check resolution')])
  assert.equal((await check.allHeaders()).cookie,undefined)
  await page.getByText('Local document matches',{exact:true}).waitFor()
  for(const [label,expected] of [['Download document',document],['Export history',current]] as const){
   const download=page.waitForEvent('download')
   await click(label)
   const exported=JSON.parse(await readFile(await (await download).path(),'utf8'))
   assert.deepEqual(exported,expected)
  }
  assert.equal((await post(path,input)).status,409)
  assert.equal((await post('/api/identity/rotate',{...input,version:current.version})).status,403)
  assert.deepEqual(await read(),current)
  return current
 }
 const first=await change('create',0)
 await page.setViewportSize({width:375,height:812})
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false)
 await page.setViewportSize({width:1360,height:890})
 const pinned=verifyIdentity(first).head
 const rotated=await change('rotate',1)
 const latest=verifyIdentity(rotated,pinned)
 assert.ok(latest.pinMatched)
 assert.throws(()=>verifyIdentity(first,latest.head))
 assert.equal(rotated.did,first.did)
 assert.equal(rotated.url,first.url)
 assert.deepEqual(rotated.history[0],first.history[0])
 assert.notDeepEqual(rotated.history[1].publicKeyJwk,first.history[0].publicKeyJwk)
 assert.notEqual(rotated.document.verificationMethod[0].id,first.document.verificationMethod[0].id)
 await page.reload()
 assert.deepEqual(await read(),rotated)
 console.log('Verified opt-in DID publication, anonymous resolution, passkey-bound rotation and replay rejection.')
}

// The fixture is a separate Rust executable listening on an ephemeral
// loopback address and a private Unix socket. No payment wallet is opened.
const root=join(import.meta.dir,'..')
const prebuilt=Bun.argv.includes('--prebuilt')
if(!prebuilt){
 const build=Bun.spawnSync(['cargo','+1.96.0','build','--locked','--manifest-path','backend/Cargo.toml','--example','zec_fixture'],
 {cwd:root,stdout:'inherit',stderr:'inherit'})
 assert.ok(build.success,'Payment wire fixture failed to build')
}
const dir=await mkdtemp(join(tmpdir(),'w5-'))
const fixture=Bun.spawn([join(root,'backend/target/debug/examples/zec_fixture')],{
 cwd:dir,env:{PATH:process.env.PATH},stdin:'ignore',stdout:'pipe',stderr:'inherit'
})
try{
 const first=await fixture.stdout.getReader().read()
 const url=new TextDecoder().decode(first.value).trim()
 assert.match(url,/^http:\/\/127\.0\.0\.1:\d+$/)
 const dist=join(dir,'console')
 const server=await launchLocal({port:0,build:!prebuilt,dataDir:join(dir,'wallet'),reuse:false,
  env:{PATH:process.env.PATH,HOME:dir,TMPDIR:dir,WEB5_ZEC_ZATS:'10000',WEB5_STATIC_DIR:dist,
   WEB5_ZEBRA_RPC_URL:url,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),
   WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock')}})
 try{
  assert.ok(server.owned)
  await cp(join(root,'apps/console/dist'),dist,{recursive:true})
  for(const engine of [webkit,chromium]){
   const browser=await engine.launch()
   const page=await browser.newPage({viewport:engine===webkit?{width:375,height:812}:{width:1360,height:890}})
   page.setDefaultTimeout(5500)
   const failures:string[]=[]
   page.on('pageerror',e=>failures.push(e.message))
   const click=(name:string)=>page.getByRole('button',{name,exact:true}).first().click()
   try{
    await page.route('**/*',r=>new URL(r.request().url()).origin===server.url?r.continue():r.abort())
    await page.goto(server.url+'/workspace/')
    await page.getByLabel('Display name').waitFor()
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false)
    if(process.env.WEB5_SHOTS)await page.screenshot({path:join(process.env.WEB5_SHOTS,'wallet-'+engine.name()+'.png')})
    if(engine===webkit)continue
    const post=<T=unknown>(path:string,input:Record<string,unknown>={})=>page.evaluate(async({path,input})=>{
     const res=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)})
     return {status:res.status,body:await res.json() as T}
    },{path,input})
    const vault=async()=>(await post<Vault>('/api/dcx/list')).body
    assert.equal((await post('/api/org/list')).status,401)
    const founder=await register(page,'Passkey test')
    await walletIdentity(page,server.url,post)
    const empty=await vault()
    assert.deepEqual(empty.credentials,[])
    assert.deepEqual(empty.orders,[])
    assert.equal(empty.config.asset,'ZEC')
    assert.equal((await post('/api/org/create',{name:'Unapproved'})).status,403)
    await click('Credentials')
    await click('Issue enrollment credential')
    await click('Verify')
    await page.getByText(/Signature and status verified/).waitFor()
    const issued=await vault()
    assert.equal(issued.credentials.length,1)
    assert.deepEqual(issued.orders,[])
    await click('Present credential and request quote')
    const payLink=page.getByRole('link',{name:'Open Zcash wallet'})
    await payLink.waitFor()
    await page.getByText('Zcash mainnet').first().waitFor()
    await page.getByText('0.00010000 ZEC').first().waitFor()
    const [order]=(await vault()).orders
    assert.ok(order)
    const terms=order.required.accepts[0]!
    assert.match(terms.payTo,/^u1[a-z0-9]{104}$/)
    assert.equal(await payLink.getAttribute('href'),'zcash:'+terms.payTo+'?amount=0.00010000')
    await page.getByText(/Send a shielded Ironwood payment/).waitFor()
    await page.setViewportSize({width:375,height:812})
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false)
    await page.setViewportSize({width:1360,height:890})
    // Keep the scoped grant out of the user's clipboard.
    await page.evaluate(()=>{Object.defineProperty(navigator,'clipboard',{value:{
     writeText:async(text:string)=>{sessionStorage.setItem('testGrant',text)}
    }})})
    await page.getByText('Delegate to an x402 payment agent').click()
    await click('Copy agent grant')
    const grant:Record<string,unknown>=JSON.parse(await page.evaluate(()=>sessionStorage.getItem('testGrant')!))
    assert.equal(grant.payTo,terms.payTo)
    assert.equal(grant.orderId,order.id)
    assert.equal(grant.maxAmount,'10000')
    assert.equal(grant.maxFee,'')
    assert.equal(grant.dcxNonce,terms.extra.dcxNonce)
    const txid='ba'.repeat(32)
    await page.getByLabel('Zcash transaction ID').fill(txid)
    await click('Verify payment')
    await page.getByText('Active enrollment',{exact:true}).waitFor()
    const paid=await vault()
    assert.equal(paid.credentials.length,2)
    const [released]=paid.orders
    assert.ok(released)
    assert.equal(released.id,order.id)
    assert.equal(released.status,'issued')
    assert.equal(released.receipt?.transaction,txid)
    assert.equal(released.receipt?.network,'zcash:mainnet')
    assert.equal(released.receipt?.amount,'10000')
    await click('My workspace')
    await click('New organization')
    await page.getByLabel('Organization name').fill('Independent Works')
    await click('Sign and create')
    await click('Evidence')
    await click('Verify history')
    await page.locator('.ev-report').waitFor()
    assert.match(await page.locator('.ev-report').innerText(),/replayed/)
    const download=page.waitForEvent('download')
    await click('Export JSON')
    const book:History=JSON.parse(await readFile(await (await download).path(),'utf8'))
    assert.equal(book.events.length,1)
    assert.equal(book.state.governance.actors.length,1)
    assert.equal(book.state.cases.items.length+book.state.work.missions.length,0)
    await verifyApprovals(book,server.url,[founder])
    for(const label of ['Process studio','Cases','Missions','Governance','Members']){
     await click(label)
     await page.locator('main h1').first().waitFor()
    }
    await click('Invite member')
    await page.getByLabel('reviewer',{exact:true}).check()
    await click('Review invitation')
    await click('Sign invitation')
    const code=await page.getByLabel('Invitation code').inputValue()
    await click('Done')
    const other=await browser.newPage()
    other.setDefaultTimeout(5000)
    await other.route('**/*',r=>new URL(r.request().url()).origin===server.url?r.continue():r.abort())
    await other.goto(server.url+'/workspace/')
    const reviewer=await register(other,'Independent reviewer')
    assert.notEqual(reviewer.devicePublicKey,founder.devicePublicKey)
    assert.equal(await readIdentity(other),null)
    const press=(name:string)=>other.getByRole('button',{name,exact:true}).first().click()
    await press('Join with code')
    await other.getByLabel('Invitation code').fill(code)
    await press('Review invitation')
    await press('Sign and join')
    await other.getByText('Independent reviewer (you)').waitFor()
    await other.close()
    const joined=(await post<{book:History}>('/api/org/read',{realm:book.realm})).body.book
    assert.equal(joined.events.length,3)
    assert.equal(JSON.stringify(joined).includes(code),false)
    await verifyApprovals(joined,server.url,[founder,founder,reviewer])
    await click('Sign out')
    await page.getByLabel('Display name').waitFor()
    assert.equal(new URL(page.url()).pathname,'/workspace/','Signing out must stay within the hosted workspace.')
    assert.equal((await post<{user:unknown}>('/api/session')).body.user,null)
    // A fresh, valid WebAuthn assertion alone must never restore a session.
    for(const mode of ['missing','tampered']){
     const ticket=await post<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>('/api/auth/login/options')
     assert.equal(ticket.status,200)
     const {requestId,options}=ticket.body
     const response=await page.evaluate(async opts=>(await navigator.credentials.get({
      publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),options)
     assert.equal(response.id,founder.id)
     const proof=await browserProof(page,'login',requestId,options.challenge,response)
     assert.equal(proof.devicePublicKey,founder.devicePublicKey)
     const corrupted=decode(proof.deviceSignature)
     corrupted[0]^=1
     const invalid=mode==='missing'?{}:{...proof,deviceSignature:corrupted.toString('base64url')}
     assert.equal((await post('/api/auth/login/verify',{requestId,response,...invalid})).status,403)
     // Failed challenges are consumed even if retried with the correct proof.
     assert.equal((await post('/api/auth/login/verify',{requestId,response,...proof})).status,403)
     assert.equal((await post<{user:unknown}>('/api/session')).body.user,null)
    }
    const [login]=await Promise.all([
     page.waitForRequest('**/api/auth/login/verify'),
     click('Sign in with passkey')
    ])
    const payload:DeviceProof & {response:{id:string}}=login.postDataJSON()
    checkDeviceProof(payload)
    assert.equal(payload.response.id,founder.id)
    assert.equal(payload.devicePublicKey,founder.devicePublicKey)
    await page.getByText('Independent Works',{exact:true}).first().waitFor()
    assert.deepEqual((await vault()).credentials,paid.credentials)
    assert.deepEqual(failures,[])
    console.log('Verified wallet registration, empty state, free DCX issuance, Ironwood ZEC x402 via isolated Rust wire fixtures, ML-DSA approvals, export, logout, rejected missing or altered device signatures and discoverable sign-in.')
   }catch(e){
    console.error(failures,(await page.locator('body').innerText()).slice(-650))
    throw e
   }finally{await browser.close()}
  }
 }finally{await server.close()}
}finally{
 fixture.kill()
 await fixture.exited
 await rm(dir,{recursive:true,force:true})
}
