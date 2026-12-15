// Run after building the Rust binary and console. This test never reuses
// running services or user storage. Both identities use virtual authenticators.
import assert from 'node:assert/strict'
import {createHash,X509Certificate} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {cp,mkdtemp,rm,readFile,writeFile} from 'node:fs/promises'
import {request} from 'node:http'
import {createServer} from 'node:https'
import {createServer as tcp} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser} from 'playwright'
import {launchLocal,type LocalService} from '../../scripts/local.ts'

const root=await mkdtemp(join(tmpdir(),'web5-peer-'))
const binary=join(import.meta.dir,'../../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const staticDir=join(root,'console')
const errors:string[]=[]
const cleanup:Array<()=>Promise<void>>=[]
async function certificates(){
  const path=(file:string)=>join(root,file)
  await writeFile(path('ca.cnf'),'[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
  await writeFile(path('ext.cnf'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
  const run=(...args:string[])=>execFileSync('openssl',args,{cwd:root,stdio:'ignore'})
  run('req','-x509','-nodes','-config','ca.cnf','-newkey','rsa:2048','-keyout','ca.key','-out','ca.pem','-subj','/CN=Test root','-days','1')
  run('req','-new','-nodes','-config','ca.cnf','-newkey','rsa:2048','-keyout','key.pem','-out','req','-subj','/CN=localhost')
  run('x509','-req','-in','req','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-extfile','ext.cnf','-out','cert.pem')
  return {key:await readFile(path('key.pem')),cert:await readFile(path('cert.pem'))}
}
async function port(server:ReturnType<typeof tcp>){
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  const info=server.address()
  assert(info&&typeof info!=='string')
  return info.port
}
async function peer(name:string,keys:Awaited<ReturnType<typeof certificates>>){
  let service:LocalService|undefined
  const pendingChecks=new Set(['/api/openid/wire/confirm','/api/openid/wire/status'])
  const proxy=createServer(keys,(req,res)=>{
    const upstream=request({hostname:'127.0.0.1',port:internalPort,method:req.method,path:req.url,
      headers:{...req.headers,host:new URL(origin).host,connection:'close'}},incoming=>{
      if(req.method==='POST'&&incoming.statusCode===200)pendingChecks.delete(req.url??'')
      res.writeHead(incoming.statusCode??502,incoming.headers)
      incoming.pipe(res)
    })
    upstream.on('error',()=>{res.writeHead(502);res.end()})
    req.pipe(upstream)
  })
  const origin='https://localhost:'+await port(proxy)
  cleanup.push(async()=>{
    await service?.close()
    proxy.closeAllConnections()
    proxy.close()
  })
  const reserve=tcp()
  const internalPort=await port(reserve)
  await new Promise<void>(resolve=>reserve.close(()=>resolve()))
  async function launch(remote:string,pin?:string){
    await service?.close()
    service=await launchLocal({dataDir:join(root,name),port:internalPort,binary,reuse:false,build:false,
      env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_ORIGIN:origin,WEB5_STATIC_DIR:staticDir,
        WEB5_FEDERATION_PEERS:remote,WEB5_FEDERATION_CA_FILE:join(root,'ca.pem'),
        WEB5_OPENID_PINS:JSON.stringify(pin?{[remote]:pin}:{})}})
    assert(service.owned)
  }
  // Read each authority's own key over loopback before configuring its peer.
  async function fingerprint(){
    const result=await fetch('http://127.0.0.1:'+internalPort+'/.well-known/openid-credential-issuer',
      {headers:{host:new URL(origin).host},redirect:'error'})
    assert.equal(result.status,200)
    const meta=await result.json() as {credential_issuer:string,jwks:{keys:Array<{kid:string,kty:string,alg:string,pub:string}>}}
    assert.equal(meta.credential_issuer,origin)
    const jwk=meta.jwks.keys[0]
    const {alg,kty,pub}=jwk
    assert.equal(kty,'AKP')
    assert.equal(alg,'ML-DSA-65')
    assert(!('priv' in jwk))
    const raw=Buffer.from(pub,'base64url')
    assert.equal(raw.length,1952)
    assert.equal(raw.toString('base64url'),pub)
    const fingerprint=createHash('sha256').update(JSON.stringify({alg,kty,pub})).digest()
    assert.equal(jwk.kid,fingerprint.toString('base64url'))
    return 'sha256:'+fingerprint.toString('hex')
  }
  return {origin,launch,fingerprint,pendingChecks}
}
async function wallet(browser:Browser,origin:string,name:string){
  // Chromium trusts only this isolated test context's loopback page. Rust
  // independently validates each partner against the temporary CA.
  const page=await browser.newPage({viewport:{width:375,height:810}})
  page.setDefaultTimeout(30000)
  page.on('pageerror',e=>errors.push(e.message))
  await page.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort())
  const client=await page.context().newCDPSession(page)
  await client.send('WebAuthn.enable')
  await client.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  const button=(name:string)=>page.getByRole('button',{name,exact:true})
  const click=(name:string)=>button(name).click()
  const refresh=()=>page.locator('main').getByRole('button',{name:'Refresh',exact:true}).click()
  const nav=async(name:string)=>{await click('Navigation');await click(name)}
  const sign=async(name:string)=>{
    await click(name)
    await click('Sign with passkey')
    await page.locator('dialog').waitFor({state:'hidden'})
  }
  const fits=async()=>assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1))
  await page.goto(origin+'/workspace/')
  await page.getByLabel('Display name').fill(name)
  await click('Create workspace account')
  await button('New organization').waitFor()
  async function enroll(){
    await nav('Credentials')
    const alert=page.getByRole('alert')
    await button('Issue enrollment credential').or(alert).first().waitFor()
    if(await alert.count())throw Error('Credential service unavailable. '+await alert.first().textContent())
    await click('Issue enrollment credential')
    await button('Export JWT').waitFor()
    await nav('Exchange')
  }
  await enroll()
  await sign('Create connection card')
  const card=await page.locator('main details').filter({hasText:'View card JSON'}).locator('pre').textContent()
  assert(card)
  const {did}=JSON.parse(card) as {did:string}
  assert(did.startsWith('did:jwk:'))
  const key=JSON.parse(Buffer.from(did.slice(8),'base64url').toString('utf8')) as {pub:string}
  assert.deepEqual(key,{alg:'ML-DSA-65',kty:'AKP',pub:key.pub})
  assert.equal(Buffer.from(key.pub,'base64url').length,1952)
  async function trust(partner:string){
    await page.getByLabel('Partner card JSON').fill(partner)
    await sign('Review partner')
  }
  async function send(purpose:string){
    await page.getByRole('combobox').first().selectOption({index:1})
    await page.getByRole('combobox').last().selectOption({index:1})
    await page.getByLabel('Purpose').fill(purpose)
    await sign('Review disclosure')
    await page.getByText('delivered',{exact:true}).waitFor()
  }
  async function inspect(uri:string){
    await page.getByLabel('Offer or presentation request URI').fill(uri)
    await click('Review request')
  }
  return {page,button,origin,click,nav,sign,fits,refresh,card,trust,send,inspect}
}
type Wallet=Awaited<ReturnType<typeof wallet>>
async function present(issuer:Wallet,holder:Wallet){
  await issuer.page.getByLabel('Local credential').selectOption({index:1})
  await issuer.click('Sign and create offer')
  const link=issuer.page.getByLabel('Private URI')
  await holder.inspect(await link.inputValue())
  await holder.page.getByLabel('Transaction code (8 digits)').fill(await issuer.page.getByLabel('Private transaction code').inputValue())
  assert.equal(await holder.button('Sign and import').isEnabled(),false)
  await holder.page.getByRole('checkbox').check()
  await holder.click('Sign and import')
  await holder.page.getByText(/Credential imported/).waitFor()
  await issuer.click('Close private link')
  await issuer.page.getByLabel('Trusted issuer').selectOption(issuer.origin)
  await issuer.click('Sign and create request')
  await holder.inspect(await link.inputValue())
  await holder.page.getByRole('combobox',{name:'Imported credential'}).selectOption({index:1})
  assert.equal(await holder.button('Sign and present').isEnabled(),false)
  await holder.fits()
  await holder.page.getByRole('checkbox').check()
  await holder.click('Sign and present')
  await holder.page.getByText(/verifier confirmed/).waitFor()
  await issuer.click('Close private link')
  await issuer.refresh()
  await issuer.page.getByText('verified',{exact:true}).waitFor()
}
try{
  // Keep both origins on the same assets even when another local build runs.
  await cp(join(import.meta.dir,'dist'),staticDir,{recursive:true})
  const keys=await certificates()
  const alpha=await peer('alpha',keys)
  const beta=await peer('beta',keys)
  await alpha.launch(beta.origin)
  await beta.launch(alpha.origin)
  const aPin=await alpha.fingerprint(),bPin=await beta.fingerprint()
  assert.notEqual(aPin,bPin)
  await alpha.launch(beta.origin,bPin)
  await beta.launch(alpha.origin,aPin)
  const spki=new X509Certificate(keys.cert).publicKey.export({type:'spki',format:'der'})
  const certificatePin=createHash('sha256').update(spki).digest('base64')
  const browser=await chromium.launch({args:['--ignore-certificate-errors-spki-list='+certificatePin]})
  cleanup.push(()=>browser.close())
  const a=await wallet(browser,alpha.origin,'First independent wallet')
  const b=await wallet(browser,beta.origin,'Second independent wallet')
  await a.trust(b.card)
  await b.trust(a.card)
  for(const w of [a,b]){await w.sign('Rotate transport DID');await w.fits()}
  for(const [sender,recipient] of [[a,b],[b,a]] as const){
    await sender.send('Verify enrollment')
    await recipient.refresh()
    await recipient.sign('Accept')
    await sender.click('Check decision')
    await sender.page.getByText('Partner accepted').waitFor()
    await sender.fits()
  }
  await a.click('OpenID')
  await b.click('OpenID')
  await present(a,b)
  await present(b,a)
  for(const host of [alpha,beta])assert.deepEqual([...host.pendingChecks],[])
  await b.nav('Credentials')
  b.page.once('dialog',d=>d.accept())
  await b.click('Revoke')
  await b.page.getByText('Revoked',{exact:true}).waitFor()
  await a.click('Trusted partners')
  await a.click('Check status')
  await a.page.getByText('revoked',{exact:true}).waitFor()
  await a.sign('Suspend')
  await a.sign('Resume')
  await a.fits()
  assert.deepEqual(errors,[])
  console.log('Verified two Rust authorities, passkeys, encrypted exchange, rotation, OpenID presentation, withdrawal and suspension.')
}finally{
  for(const close of cleanup.reverse())await close()
  await rm(root,{recursive:true,force:true})
}
