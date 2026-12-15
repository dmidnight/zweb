// Independent wallets and a peer on loopback. Uses synthetic chain data and a local delivery sink only.
import assert from 'node:assert/strict'
import {cp,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type Browser,type Page} from 'playwright'
import {validAddress} from '../apps/console/src/uaddress.ts'
import {verifyJwk} from '../packages/pq/index.ts'
import {bytes,hash,keypair} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'
import {browserProof} from './test-device.ts'
import {checkDiscovery} from './discover-e2e.ts'
import {authorize,validIssuerKey,receiptCommitment,type Issuer,type ResolveGrant} from '../packages/marketplace/index.ts'
type Vault={id:string,digest:string,receiver:string,address:string,approvals:string[],status:string,migrationReady?:boolean,closureStatement?:{sweeps:string[]},closureDigest?:string,closureBlock?:string}
type Treasury={organizations:{realm:string,members:{id:string,name:string}[]}[],vaults:Vault[],revenues:{vault:string,invoice:string,amount:string,transaction:string}[]}
type Offer={id:string,credentialType:string,origin:string,signature:string,key:JsonWebKey,ratingCount:number,ratingSum:number,beneficiary:{id:string,receiver:string}}
type Status={listingZats:string|null,organizations:{realm:string}[],applications:{id:string,status:string,subject:string}[],credentials:{id:string,jwt:string,revoked:boolean}[]}
const optimized=Bun.argv.includes('--optimized')
const binary=join(import.meta.dir,'../backend/target',optimized?'release':'debug','web5')
const base='/api/market/'
const errors:string[]=[]
let other:LocalService|undefined
type Order={id:string,required:{x402Version:number,resource:{url:string},accepts:{payTo:string,amount:string,network:string,scheme:string,extra:{market:{vault?:string}}}[]}}
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
async function wallet(browser:Browser,url:string,name:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(15000)
  await page.route('**/*',route=>{
    const req=route.request()
    if(new URL(req.url()).origin!==url){
      errors.push('External request')
      return route.abort()
    }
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
  return page
}
type Body=Record<string,unknown>
function post(page:Page,path:string,data:Body={}){
  const origin=new URL(page.url()).origin
  return page.request.post(origin+path,{headers:{Origin:origin},data})
}
async function ok<T>(page:Page,path:string,body:Body={}):Promise<T>{
  const result=await post(page,path,body)
  assert.equal(result.status(),200,path)
  return result.json()
}
// Exercise server-side controls independently of the UI's own validation.
async function approved(page:Page,path:string,body:Body){
  const digest=hash(['web5.command.v1',path,body])
  const ticket=await ok<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>(page,'/api/auth/approve/options',{digest})
  const response=await page.evaluate(async opts=>(await navigator.credentials.get({
    publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
  const proof=await browserProof(page,'approve',ticket.requestId,ticket.options.challenge,response)
  const {approvalId}=await ok<{approvalId:string}>(page,'/api/auth/approve/verify',{requestId:ticket.requestId,response,...proof})
  return post(page,path,{...body,approvalId})
}


const root=join(import.meta.dir,'..')
const prebuilt=Bun.argv.includes('--prebuilt')
if(!prebuilt){
  const build=Bun.spawnSync(['cargo','+1.96.0','build','--locked','--manifest-path','backend/Cargo.toml','--example','zec_fixture'],
    {cwd:root,stdout:'inherit',stderr:'inherit'})
  assert.ok(build.success,'Failed to build isolated wire fixture')
}
const dir=await mkdtemp(join(tmpdir(),'zw-m-'))
const fixture=Bun.spawn([join(root,'backend/target/debug/examples/zec_fixture')],{
  cwd:dir,env:{PATH:process.env.PATH},stdin:'ignore',stdout:'pipe',stderr:'inherit'
})
let browser:Browser|undefined
let service:LocalService|undefined
try{
  const rpc=new TextDecoder().decode((await fixture.stdout.getReader().read()).value).trim()
  assert.match(rpc,/^http:\/\/127\.0\.0\.1:\d+$/)
  const dist=join(dir,'console')
  const adapter=join(dir,'deliver.ts')
  const sink=join(dir,'message.json')
  const observer=join(dir,'observer.json')
  const {publicKey,sign}=keypair()
  await writeFile(observer,JSON.stringify(publicKey),{mode:0o600})
  const registry=join(dir,'registry.json')
  await writeFile(registry,'{}',{mode:0o600})
  await writeFile(adapter,`#!${process.execPath}
await Bun.write(${JSON.stringify(sink)},await Bun.stdin.text())
`,{mode:0o700})
  const env={PATH:process.env.PATH,HOME:dir,TMPDIR:dir,WEB5_STATIC_DIR:dist,ZWEB_NETWORK:'1',ZWEB_MODE:'server'}
  service=await launchLocal({port:0,binary,build:!prebuilt&&!optimized,dataDir:join(dir,'wallet'),reuse:false,
    env:{...env,ZWEB_OBSERVER_JWK_FILE:observer,ZWEB_VAULT_REGISTRY_FILE:registry,WEB5_ZEBRA_RPC_URL:rpc,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),
      WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock'),ZWEB_LISTING_ZATS:'10000',ZWEB_CONTACT_ADAPTER:adapter}})
  assert.ok(service.owned)
  await cp(join(root,'apps/console/dist'),dist,{recursive:true})
  const {url}=service
  browser=await chromium.launch()
  const status=(page:Page)=>ok<Status>(page,base+'status')
  const catalog=async()=>{
    const res=await fetch(url+base+'catalog',{redirect:'error'})
    assert.equal(res.status,200)
    return (await res.json() as {offers:Offer[]}).offers
  }
  async function market(page:Page){
    await page.goto(url+'/workspace/#/market')
    await page.getByRole('heading',{name:'Credential marketplace'}).waitFor()
  }
  async function run(page:Page,path:string,name:string){
    const [res]=await Promise.all([page.waitForResponse(url+base+path),click(page,name)])
    assert.equal(res.status(),200,path+' failed ('+res.status()+')')
    return res.json()
  }
  async function rejected(page:Page,path:string,body:Body){
    const res=await approved(page,base+path,body)
    assert.ok([400,403,404,409,410,422].includes(res.status()),path+' should fail, got '+res.status())
  }
  function pay(page:Page,{required,id}:Order,transaction:string){
    const proof={x402Version:2,resource:required.resource,accepted:required.accepts[0],payload:{transaction}}
    return page.request.post(url+base+'pay/'+id,{headers:{Origin:url,'PAYMENT-SIGNATURE':btoa(JSON.stringify(proof))},data:{}})
  }
  async function settle(page:Page,order:Order,transaction:string){
    const {required,id}=order
    const path=base+'pay/'+id
    const response=await post(page,path)
    assert.equal(response.status(),402)
    assert.deepEqual(JSON.parse(atob(response.headers()['payment-required'])),required)
    assert.equal(required.x402Version,2)
    assert.equal(required.resource.url,url+path)
    assert.equal(required.accepts.length,1)
    const [term]=required.accepts
    assert.equal(term.scheme,'exact-zec')
    assert.equal(term.network,'zcash:mainnet')
    assert.equal(term.amount,'10000')
    assert.match(term.payTo,/^u1[a-z0-9]{104}$/)
    const section=page.locator('.market-payment')
    await section.getByLabel('Zcash transaction ID').fill(transaction)
    const [payment]=await Promise.all([page.waitForResponse(r=>r.url()===url+path&&r.status()!==402),
      section.getByRole('button',{name:'Verify payment'}).click()])
    assert.equal(payment.status(),200)
    assert.ok(payment.headers()['payment-response'])
    const again=await pay(page,order,transaction)
    assert.equal(again.status(),200)
    assert.deepEqual((await again.json()).receipt,(await payment.json()).receipt)
    return term.payTo
  }
  const owner=await wallet(browser,url,'Marketplace operator')
  await click(owner,'New organization')
  await field(owner,'Organization name').fill('Integration authority')
  await click(owner,'Sign and create')
  await button(owner,'Evidence').waitFor()
  const officer=await wallet(browser,url,'Independent custodian')
  await click(owner,'Members')
  await click(owner,'Invite member')
  await owner.getByRole('checkbox',{name:'custodian',exact:true}).check()
  await click(owner,'Review invitation')
  await click(owner,'Sign invitation')
  const invitation=await field(owner,'Invitation code').inputValue()
  await click(owner,'Done')
  await click(officer,'Join with code')
  await field(officer,'Invitation code').fill(invitation)
  await click(officer,'Review invitation')
  await click(officer,'Sign and join')
  await button(officer,'Evidence').waitFor()
  await market(owner)
  const {listingZats,organizations}=await status(owner)
  assert.equal(listingZats,'10000')
  assert.equal(organizations.length,1)
  const title='Email verification'
  const description='Confirms a one-time email challenge.'
  const credentialType='EmailReceipt'
  const realm=organizations[0].realm
  const treasury=(page:Page)=>ok<Treasury>(page,'/api/treasury/status')
  const members=(await treasury(owner)).organizations.find(o=>o.realm===realm)!.members
  const signers=members.map(m=>m.id).sort()
  assert.equal(new Set(signers).size,2)
  // The test receiver probe encodes these 32 bytes as a compressed Pallas point.
  const receiver='aa'.repeat(32)
  const replacement='22'.repeat(32)
  const groupKey='114f1378df1fb0cbe36b75272d6ad7176a2c3995edd8df173236561703e07732'
  const nextKey='262473baab7c8fbf24c39e0b2d2dd4736f7b74d7f3b6d32d1e8c62421368ad0e'
  const shared={realm,threshold:2,signers}
  const config={...shared,name:'Provider income',purpose:'revenue',dailyLimit:'100000',receiver,groupKey}
  const successor={...config,name:'Replacement income',receiver:replacement,groupKey:nextKey}
  async function act(page:Page,op:string,fields:Body){
    const res=await approved(page,'/api/treasury/'+op,fields)
    if(!res.ok())console.error(op,(await res.json()).error)
    assert.equal(res.status(),200,op)
    return (await res.json() as {vault:Vault}).vault
  }
  const binding=({id,digest}:Vault)=>({id,digest})
  assert.ok(!(await approved(owner,'/api/treasury/create',config)).ok(),'Unregistered recipient accepted')
  await writeFile(registry,JSON.stringify({[receiver]:{...shared,groupKey},[replacement]:{...shared,groupKey:nextKey}}))
  const vault=await act(owner,'create',config)
  assert.equal(vault.status,'pending')
  assert.equal((await approved(owner,'/api/treasury/approve',{id:vault.id,digest:hash({})})).status(),409)
  assert.equal((await act(owner,'approve',binding(vault))).status,'pending')
  assert.equal((await approved(owner,'/api/treasury/approve',binding(vault))).status(),409)
  const beneficiary={id:vault.id,receiver}
  const offer={realm,title,description,credentialType,amount:'10000',vaultId:vault.id}
  const holder=await wallet(browser,url,'Marketplace holder')
  await rejected(owner,'publish',offer)
  assert.ok(!(await approved(holder,'/api/treasury/approve',binding(vault))).ok())
  const activated=await act(officer,'approve',binding(vault))
  assert.equal(activated.status,'active')
  assert.deepEqual([...activated.approvals].sort(),signers)
  await owner.reload()
  await rejected(holder,'publish',offer)
  await click(owner,'Publish')
  await field(owner,'Listing title').fill(title)
  await field(owner,'Description').fill(description)
  await field(owner,'Credential type').fill(credentialType)
  await field(owner,'Price in zatoshis').fill(offer.amount)
  await owner.locator('select[name="vaultId"]').selectOption(vault.id)
  const {id:offerId,order:first}=await run(owner,'publish','Create listing') as {id:string,order:Order}
  assert.deepEqual(await catalog(),[])
  await rejected(holder,'apply',{offerId})
  const firstTx='ba'.repeat(32)
  assert.equal(first.required.accepts[0].extra.market.vault,undefined)
  const address=await settle(owner,first,firstTx)
  const items=await catalog()
  assert.equal(items.length,1)
  assert.equal(items[0].id,offerId)
  assert.deepEqual(items[0].beneficiary,beneficiary)
  const {signature,...unsigned}=items[0]
  assert.ok(validIssuerKey(url,unsigned.key))
  assert.equal(Buffer.from(signature,'base64url').length,3309)
  const valid=(body:unknown)=>verifyJwk(unsigned.key,bytes(body),signature)
  assert.ok(valid(unsigned))
  assert.equal(valid({...unsigned,amount:'0'}),false)

  const node=await ok<{addresses:string[]}>(owner,'/api/network/status')
  const bootstrap=node.addresses.find(v=>v.includes('/tcp/'))
  assert.ok(bootstrap)
  const token=crypto.randomUUID().replaceAll('-','')
  other=await launchLocal({port:0,binary,reuse:false,build:false,dataDir:join(dir,'peer','wallet'),
    env:{...env,ZWEB_BOOTSTRAP:bootstrap,ZWEB_DISCOVERY_TOKEN:token}})
  const remote=await wallet(browser,other.url,'Marketplace resolver')
  async function search(){
    return (await ok<{offers:Offer[]}>(remote,base+'search',{credentialType})).offers
  }
  let found:Offer|undefined
  for(let i=0;i<20&&!found;i++){
    found=(await search()).find(x=>x.id===offerId)
    if(!found)await Bun.sleep(300)
  }
  assert.ok(found,'Remote discovery missed settled offer')
  assert.equal(found.origin,url)
  assert.deepEqual(found.key,unsigned.key)
  await checkDiscovery(other.url,token,url,offer,offerId,beneficiary)
  assert.equal((await status(remote)).listingZats,null)
  await remote.goto(other.url+'/workspace/#/market')
  await field(remote,'Search by credential type').fill(credentialType)
  await click(remote,'Search')
  const fingerprint=field(remote,'Trusted key fingerprint')
  await fingerprint.fill(hash({}))
  await click(remote,'Check and save key')
  const visit=remote.getByRole('link',{name:'Visit issuer'})
  assert.equal(await visit.count(),0)
  await fingerprint.fill(hash(unsigned.key))
  await click(remote,'Check and save key')
  assert.equal(await visit.getAttribute('href'),url+'/workspace/#/market')
  console.log('Verified paid publication and discovery on an independent peer.')

  await market(holder)
  const applicationId=(await run(holder,'apply','Apply')).application.id as string
  assert.ok(applicationId)
  await rejected(holder,'claim',{applicationId})
  await rejected(owner,'review',{applicationId,approve:true})
  await rejected(holder,'rate',{applicationId,stars:4})
  const email='holder@example.org'
  await click(holder,'Applications')
  await field(holder,'Delivery address').fill(email)
  const challenge=await run(holder,'contact/start','Send code')
  const message=JSON.parse(await readFile(sink,'utf8'))
  assert.equal(message.channel,credentialType)
  assert.equal(message.address,email)
  assert.match(message.code,/^\d{8}$/)
  assert.ok(challenge.opening&&challenge.commitment)
  assert.equal(challenge.commitment,hash(['zweb.contact.v1',credentialType,email,challenge.opening]))
  const code=message.code as string
  await rejected(holder,'contact/confirm',{applicationId,code:code==='11111111'?'22222222':'11111111'})
  await field(holder,'Verification code').fill(code)
  await run(holder,'contact/confirm','Verify code')
  await rejected(holder,'contact/confirm',{applicationId,code})
  const {order:second}=await run(holder,'claim','Claim credential') as {order:Order}
  assert.equal(second.required.accepts[0].extra.market.vault,receiver)
  const modified=structuredClone(second)
  modified.required.accepts[0].extra.market.vault=replacement
  assert.equal((await pay(holder,modified,'bb'.repeat(32))).status(),422)
  assert.deepEqual((await treasury(officer)).revenues,[])
  assert.notEqual(second.id,first.id)
  assert.equal((await status(holder)).credentials.length,0)
  assert.equal((await pay(holder,second,firstTx)).status(),409)
  assert.notEqual(await settle(holder,second,'bb'.repeat(32)),address)
  const income=(await treasury(officer)).revenues
  assert.equal(income.length,1)
  assert.equal(income[0].vault,vault.id)
  assert.equal(income[0].invoice,second.id)
  assert.equal(income[0].amount,offer.amount)
  assert.equal(income[0].transaction,'bb'.repeat(32))
  const {credentials,applications}=await status(holder)
  assert.equal(credentials.length,1)
  const [credential]=credentials
  const [header,payload,sig]=credential.jwt.split('.')
  const claims=JSON.parse(Buffer.from(payload,'base64url').toString())
  assert.equal(claims.issuer,url)
  assert.ok(claims.type.includes(credentialType))
  assert.ok(JSON.stringify(claims).includes(challenge.commitment))
  const jwks=await (await fetch(url+'/api/dcx/jwks')).json() as {keys:Issuer['key'][]}
  const issuerKey=jwks.keys.find(k=>k.kid===JSON.parse(Buffer.from(header,'base64url').toString()).kid)
  assert.ok(issuerKey)
  assert.ok(validIssuerKey(url,issuerKey))
  assert.equal(JSON.parse(Buffer.from(header,'base64url').toString()).alg,'ML-DSA-65')
  assert.ok(verifyJwk(issuerKey,Buffer.from(header+'.'+payload),sig))
  const statusUrl=url+base+'status/'+credential.id
  assert.equal((await fetch(statusUrl)).status,422)
  assert.equal((await fetch(statusUrl,{headers:{'X-Zweb-Nonce':'invalid'}})).status,422)
  const credentialStatus=async()=>{
    const nonce=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url')
    const res=await fetch(statusUrl,{headers:{'X-Zweb-Nonce':nonce}})
    assert.equal(res.status,200)
    const {signature,...status}=await res.json() as {signature:string,revoked:boolean,nonce:string}
    assert.equal(status.nonce,nonce)
    assert.ok(verifyJwk(issuerKey,bytes(status),signature))
    assert.ok(!verifyJwk(issuerKey,bytes({...status,revoked:!status.revoked}),signature))
    return status
  }
  assert.equal((await credentialStatus()).revoked,false)
  const policy={beneficiary,origin:url,key:issuerKey,realm:offer.realm,offerId,credentialType,subject:applications[0].subject,
    maxAgeSeconds:600,agent:'test-agent',action:'send',resource:'test-message',
    commitment:receiptCommitment(credentialType,email,challenge.opening)}
  const delegated:ResolveGrant=async scope=>({...scope,expiresAt:new Date(Date.now()+60000).toISOString(),revoked:false})
  await assert.rejects(authorize(credential.jwt,policy,async()=>null),/delegation/)
  assert.equal((await authorize(credential.jwt,policy,delegated)).id,credential.id)
  await holder.reload()
  await click(holder,'Applications')
  await holder.locator('select[name="stars"]').selectOption('4')
  await run(holder,'rate','Submit rating')
  await rejected(holder,'rate',{applicationId,stars:5})
  await rejected(holder,'withdraw',{id:offerId})
  await rejected(holder,'revoke',{applicationId})
  const updated=await catalog()
  assert.equal(updated[0].ratingCount,1)
  assert.equal(updated[0].ratingSum,4)
  const issuerState=await status(owner)
  assert.deepEqual(issuerState.credentials,[])
  for(const view of [updated,issuerState,claims,await credentialStatus()]){
    const wire=JSON.stringify(view)
    for(const secret of [email,challenge.opening,'"'+code+'"',credential.jwt])assert.ok(!wire.includes(secret),'Unexpected private data disclosed')
  }
  await owner.reload()
  await click(owner,'Applications')
  await run(owner,'revoke','Revoke credential')
  assert.equal((await credentialStatus()).revoked,true)
  await assert.rejects(authorize(credential.jwt,policy,delegated),/revoked/)
  assert.equal((await status(holder)).credentials[0].revoked,true)
  await click(owner,'Listings')
  await run(owner,'withdraw','Withdraw')
  assert.deepEqual(await catalog(),[])
  await rejected(holder,'apply',{offerId})
  const frozen=await act(officer,'freeze',{...binding(vault),reason:'Scheduled custody change'})
  assert.equal(frozen.status,'frozen')
  await rejected(owner,'publish',offer)
  const replacementVault=await act(owner,'create',{...successor,predecessor:vault.id})
  assert.notEqual(replacementVault.address,vault.address)
  assert.ok(validAddress(vault.address)&&validAddress(replacementVault.address))
  const next=binding(replacementVault)
  for(const signer of [owner,officer])assert.equal((await act(signer,'approve',next)).status,'pending')
  assert.equal((await act(owner,'succeed',next)).status,'pending')
  const waiting=await act(officer,'succeed',next)
  assert.equal(waiting.status,'pending')
  assert.equal(waiting.migrationReady,true)
  const replacementStatus=async()=>(await treasury(owner)).vaults.find(v=>v.id===replacementVault.id)!
  assert.match((await replacementStatus()).closureBlock!,/Sweep remaining/)
  const spendPath='/api/treasury/spend/'
  const sweep={realm,vaultId:vault.id,recipient:replacementVault.address,amount:'9000',maxFee:'1000',reason:'Custody migration',
    expiresAt:new Date(Date.now()+600000).toISOString(),expiryHeight:3544100}
  assert.ok(!(await approved(owner,spendPath+'propose',{...sweep,recipient:vault.address})).ok())
  const request=await approved(owner,spendPath+'propose',sweep)
  assert.ok(request.ok(),'Migration proposal rejected')
  const {spend}=await request.json() as {spend:{id:string,digest:string,migration:string}}
  assert.equal(spend.migration,replacementVault.id)
  const item={realm,vaultId:vault.id,id:spend.id,digest:spend.digest}
  assert.ok((await approved(officer,spendPath+'approve',item)).ok())
  assert.ok((await approved(owner,spendPath+'handoff',item)).ok())
  assert.equal((await replacementStatus()).closureStatement,undefined)
  const receipt={transaction:'bc'.repeat(32),fee:'1000'}
  const observerSignature=sign({profile:'zweb.vault.settlement/1',digest:item.digest,...receipt})
  assert.ok(!(await approved(owner,spendPath+'reconcile',{...item,...receipt,signature:observerSignature})).ok(),'Accepted unmined sweep')
  await writeFile(join(dir,'sweep.confirmed'),'fixture')
  await owner.goto(url+'/workspace/#/treasuries')
  await click(owner,'Payments')
  await owner.locator('summary',{hasText:'exported'}).click()
  await field(owner,'Transaction ID').fill(receipt.transaction)
  await field(owner,'Actual fee in zatoshis').fill(receipt.fee)
  const observerInput=field(owner,'Observer signature')
  await observerInput.fill(observerSignature.slice(0,86))
  assert.ok(await observerInput.evaluate(input=>input.matches(':invalid')))
  await observerInput.fill(observerSignature)
  assert.ok(await observerInput.evaluate(input=>input.matches(':valid')))
  const [reconciled]=await Promise.all([owner.waitForResponse(url+spendPath+'reconcile'),click(owner,'Verify settlement')])
  assert.equal(reconciled.status(),200)
  const authorization=await replacementStatus()
  const statement=authorization.closureStatement!
  assert.deepEqual(statement.sweeps,[receipt.transaction])
  assert.equal(hash(statement),authorization.closureDigest)
  const closure={...next,statement,signature:sign(statement)}
  const close='/api/treasury/close'
  assert.ok(!(await approved(officer,close,closure)).ok())
  assert.ok(!(await approved(owner,close,{...closure,signature:observerSignature})).ok())
  const forged={...statement,sweeps:[]}
  assert.ok(!(await approved(owner,close,{...next,statement:forged,signature:sign(forged)})).ok())
  await owner.reload()
  const signedClosure=field(owner,'Signed closure receipt')
  await signedClosure.fill(JSON.stringify({...closure,signature:closure.signature.slice(0,86)}))
  await owner.getByRole('checkbox',{name:/I verified the destination/}).check()
  const confirm='Verify receipt and activate successor'
  await click(owner,confirm)
  await owner.getByText(/Paste the observer JSON containing/).waitFor()
  await signedClosure.fill(JSON.stringify(closure))
  const [closed]=await Promise.all([owner.waitForResponse(url+close),click(owner,confirm)])
  assert.equal(closed.status(),200)
  assert.equal((await closed.json()).vault.status,'active')
  assert.ok(!(await approved(owner,close,closure)).ok(),'Replayed closure')

  const after=await treasury(owner)
  assert.equal(after.vaults.find(v=>v.id===vault.id)?.status,'retired')
  assert.deepEqual(after.revenues,income)
  console.log('Verified provider vault enrollment, beneficiary binding, independent revenue, freeze and succession.')
  assert.deepEqual(errors,[])
  console.log('Verified email challenge, protected contact data, independent credential verification, duplicate settlement, one rating, revocation and withdrawal.')
}finally{
  try{await browser?.close()}finally{
    try{await Promise.all([service?.close(),other?.close()])}finally{
      fixture.kill()
      await fixture.exited
      await rm(dir,{recursive:true,force:true})
    }
  }
}
