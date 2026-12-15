// Compiled console plus native proof executable and synthetic chain fixture required.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {chromium,type Browser,type Page} from 'playwright'
import {hash} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'
import {browserProof} from './test-device.ts'
const optimized=Bun.argv.includes('--optimized')
const binary=join(import.meta.dir,'../backend/target',optimized?'release':'debug','web5')
const base='/api/market/'
const errors:string[]=[]
const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
async function wallet(browser:Browser,url:string,name:string){
  const page=await browser.newPage({serviceWorkers:'block'})
  page.setDefaultTimeout(30000)
  await page.route('**/*',route=>{
    const req=route.request()
    if(new URL(req.url()).origin!==url){
      errors.push('External request')
      return route.abort()
    }
    traffic.push(req.url(),req.postData()??"");return route.continue()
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
const traffic:string[]=[]
const root=await mkdtemp(join(tmpdir(),'age-proof-'))
const path=(s:string)=>join(root,s+'.json')
const birthDate='1990-03-07'
function issuer(op:string,out:string,input?:object){
 const proc=Bun.spawnSync([process.execPath,'scripts/proofs.ts',op,join(root,'issuer'),path(out)],{stdin:input?Buffer.from(JSON.stringify(input)):'ignore',timeout:150000})
 assert.equal(proc.exitCode,0,proc.stderr.toString())
}
const load=(p:Page,s:string,f:string)=>field(p,s).setInputFiles(path(f))
async function save(p:Page,name:string){
 const dl=p.waitForEvent('download')
 await click(p,'Save '+name)
 await (await dl).saveAs(path(name))
}
const dir=root
const fixture=Bun.spawn([join(import.meta.dir,'..','backend/target/debug/examples/zec_fixture')],{
  cwd:dir,env:{PATH:process.env.PATH},stdin:'ignore',stdout:'pipe',stderr:'inherit'
})
let browser:Browser|undefined
let service:LocalService|undefined
try{
  const rpc=new TextDecoder().decode((await fixture.stdout.getReader().read()).value).trim()
  assert.match(rpc,/^http:\/\/127\.0\.0\.1:\d+$/)
  issuer('init','issuer')
  issuer('offer','offer')
  const {pin}=await Bun.file(path('issuer')).json()
  const signer=join(root,'status-key')
  function snapshot(op:string){
    const cmd=Bun.spawnSync([process.execPath,'scripts/age-status.ts',op,signer,...(op==='init'?[]:[path('issuer'),path('snapshot')])])
    assert.equal(cmd.exitCode,0,cmd.stderr.toString())
    return cmd.stdout.toString().trim()
  }
  const statusPin=snapshot('init')
  snapshot('active')
  const dist=join(dir,'console')
  await cp(join(import.meta.dir,'../apps/console/dist'),dist,{recursive:true})
  service=await launchLocal({port:0,binary,build:false,dataDir:join(dir,'wallet'),reuse:false,
    env:{PATH:process.env.PATH,HOME:dir,TMPDIR:dir,WEB5_STATIC_DIR:dist,
      WEB5_ZEBRA_RPC_URL:rpc,WEB5_ZEBRA_COOKIE_FILE:join(dir,'rpc.cookie'),
      WEB5_ORCHARD_SOCKET:join(dir,'orchard.sock'),ZWEB_LISTING_ZATS:'10000',
      ZWEB_AGE_REVOCATION:'issuer',ZWEB_AGE_STATUS_FILE:path('snapshot'),ZWEB_AGE_STATUS_PIN:statusPin,
      ZWEB_PROOF_BIN:join(import.meta.dir,'../crates/proofs/target/release/zweb-proofs'),ZWEB_AGE_ISSUER_FILE:path('issuer')}})
  assert.ok(service.owned)
  const {url}=service
  browser=await chromium.launch()
  async function market(page:Page){
    await page.goto(url+'/workspace/#/market')
    await page.getByRole('heading',{name:'Credential marketplace'}).waitFor()
  }
  async function run(page:Page,path:string,name:string){
    const [res]=await Promise.all([page.waitForResponse(url+base+path),click(page,name)])
    if(!res.ok())console.error(path, (await res.json()).error)
    assert.equal(res.status(),200,path+' failed ('+res.status()+')')
    return res.json()
  }
  async function rejected(page:Page,path:string,body:Body){
    const res=await approved(page,base+path,body)
    assert.ok([400,403,404,409,410,422].includes(res.status()),path+' should fail, got '+res.status())
  }
  const owner=await wallet(browser,url,'Marketplace operator')
  await click(owner,'New organization')
  await field(owner,'Organization name').fill('Integration authority')
  await click(owner,'Sign and create')
  await button(owner,'Evidence').waitFor()
  await market(owner)
  await click(owner,'Publish')
  await field(owner,'Listing title').fill('Age eligibility')
  await field(owner,'Description').fill('Applicants must be at least 18.')
  await field(owner,'Credential type').fill('AgeAtLeast18')
  await field(owner,'Price in zatoshis').fill('0')
  const {order}=await run(owner,'publish','Create listing')
  await field(owner,'Zcash transaction ID').fill('ba'.repeat(32))
  const [paid]=await Promise.all([owner.waitForResponse(r=>r.url()===url+base+'pay/'+order.id&&r.status()!==402),
    click(owner,'Verify payment')])
  assert.equal(paid.status(),200)
  assert.ok(paid.headers()['payment-response'])
  const h=await wallet(browser,url,'Proof holder')
  await h.goto(url+'/workspace/#/proofs')
 await click(h,'Enroll')
 await load(h,'Issuer offer','offer')
 await field(h,'Trusted issuer fingerprint').fill(pin)
 assert.equal(await h.locator('input[type="password"]').count(),0)
 await click(h,'Create blinded response')
 await save(h,'private-state')
 await save(h,'issuer-response')
 const response=await Bun.file(path('issuer-response')).json()
 issuer('issue','issued',{response,birthDate,validUntil:new Date(Date.now()+86400000).toISOString().slice(0,10)})
 await click(h,'Accept credential')
 await load(h,'Issued response','issued')
 await load(h,'Encrypted state','private-state')
 assert.equal(await h.locator('input[type="password"]').count(),0)
 await click(h,'Seal credential')
 await save(h,'private-credential')
  await market(h)
  const {application}=await run(h,'apply','Apply')
  assert.equal(application.status,'proof')
  const applicationId=application.id
  await rejected(h,'claim',{applicationId})
  await rejected(owner,'review',{applicationId,approve:true})
  const {policy}=await run(h,'age/request','Request age proof')
  assert.equal(policy.age,18)
  assert.equal(policy.audience,url)
  await field(h,'Trusted age issuer fingerprint').fill(pin)
  await load(h,'Age credential','private-credential')
  assert.equal(await h.locator('input[type="password"]').count(),0)
  const [proof,confirmed]=await Promise.all([h.waitForRequest(url+base+'age/confirm'),run(h,'age/confirm','Submit age proof')])
  assert.equal(confirmed.status,'eligible')
  const {presentation}=proof.postDataJSON()
  assert.ok(presentation)
  await rejected(h,'age/confirm',{applicationId,presentation})
  snapshot('suspend')
  await rejected(h,'claim',{applicationId})
  await rm(path('snapshot'))
  await rejected(h,'claim',{applicationId})
  snapshot('active')
  const {credential}=await run(h,'claim','Claim credential')
  assert.equal(credential.credentialType,'AgeAtLeast18')
  const claim=JSON.parse(Buffer.from(credential.jwt.split('.')[1],'base64url').toString())
  assert.ok(claim.type.includes('AgeAtLeast18'))
  const issuerView=await ok<Body>(owner,base+'status')
  const raw=JSON.stringify([issuerView,claim])
  assert.ok(!raw.includes(JSON.stringify(presentation)),'Retained proof visible to administrator')
  for(const secret of [birthDate,birthDate.replaceAll('-',''),'"privateKey":','"birthDate":','"linkSecret":']){
    assert.ok(!raw.includes(secret)&&!traffic.some(v=>v.includes(secret)),'Private input disclosed')
  }
  assert.deepEqual(errors,[])
  // Custom credentials must go through a separate owner review, never an OTP
  // or an applicant's own approval. A fresh holder has no unrelated requests.
  await click(owner,'Publish')
  await field(owner,'Listing title').fill('Project membership')
  await field(owner,'Description').fill('Independent roster check')
  await field(owner,'Credential type').fill('ProjectMember')
  const listing=await run(owner,'publish','Create listing')
  await field(owner,'Zcash transaction ID').fill('bb'.repeat(32))
  const [fee]=await Promise.all([owner.waitForResponse(r=>r.url()===url+base+'pay/'+listing.order.id&&r.status()!==402),
    click(owner,'Verify payment')])
  assert.equal(fee.status(),200)
  const member=await wallet(browser,url,'Applicant')
  await market(member)
  await field(member,'Case reference (optional)').fill('case-23')
  const [applied]=await Promise.all([member.waitForResponse(url+base+'apply'),
    member.locator('article').filter({hasText:'Project membership'}).getByRole('button',{name:'Apply',exact:true}).click()])
  assert.equal(applied.status(),200)
  const custom=(await applied.json()).application
  assert.equal(custom.status,'review')
  await rejected(member,'review',{applicationId:custom.id,approve:true})
  await rejected(member,'claim',{applicationId:custom.id})
  await click(owner,'Applications')
  await owner.getByText(/Case reference.*case-23/).waitFor()
  await run(owner,'review','Approve')
  await member.reload()
  await click(member,'Applications')
  const granted=await run(member,'claim','Claim credential')
  assert.equal(granted.credential.credentialType,'ProjectMember')
  await rejected(member,'claim',{applicationId:custom.id})
  console.log('Verified independent organization review and exactly-once issuance of a custom credential.')
  console.log('Verified paid age-gated listing, blinded issuance, browser-local proof, replay rejection and free derived credential.')
}finally{
  try{await browser?.close()}finally{
    try{await service?.close()}finally{
      fixture.kill()
      await fixture.exited
      await rm(dir,{recursive:true,force:true})
    }
  }
}
