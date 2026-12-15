// Disposable, isolated DWNs. Browser code never sees the package signers'
// keys or recipient seed. A separate zweb-seal process opens the replica.
import assert from 'node:assert/strict'
import {cp,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Page} from 'playwright'
import {recordID,type Grant} from '../packages/dwn/index.ts'
import {migrateReplicas,type Reader,type Download} from '../packages/dwn/replication.ts'
import {hash} from '../packages/kernel/index.ts'
import {browserProof} from './test-device.ts'
import {launchLocal,type LocalService} from './local.ts'

const root=await mkdtemp(join(tmpdir(),'z-pq-dwn-'))
const path=(file:string)=>join(root,file)
const services:LocalService[]=[]
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const browser=await chromium.launch()
const plaintext=Buffer.from('Private payload '+crypto.randomUUID())
const errors:string[]=[]
const secrets=[plaintext.toString(),plaintext.toString('hex')]
function cli(name:string,...args:string[]){
 const exe=join(import.meta.dir,'../crates/authority/target/release/',name)
 const p=Bun.spawnSync([exe,...args],{cwd:root,stdin:'ignore',env:{HOME:root,TMPDIR:root,PATH:process.env.PATH}})
 assert.ok(p.success,p.stderr.toString())
 return p.stdout
}
async function post<T>(page:Page,route:string,data:Record<string,unknown>={}):Promise<T>{
 const origin=new URL(page.url()).origin
 const res=await page.request.post(origin+route,{headers:{Origin:origin},data,maxRedirects:0,timeout:10000})
 try{assert.equal(res.status(),200,route);return await res.json()}
 finally{await res.dispose()}
}
async function wallet(label:string){
 const server=await launchLocal({port:0,binary,reuse:false,build:false,dataDir:path(label),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:path('static')}})
 services.push(server)
 assert.ok(server.owned)
 const page=await browser.newPage({serviceWorkers:'block'})
 page.setDefaultTimeout(15000)
 page.on('pageerror',e=>errors.push(e.name))
 await page.route('**/*',route=>{
  const request=route.request()
  const text=[request.url(),JSON.stringify(request.headers()),request.postData()].join('\n')
  if(new URL(request.url()).origin!==server.url||secrets.some(s=>text.includes(s))){
   errors.push('Unexpected outbound request')
   return route.abort()
  }
  return route.continue()
 })
 const cdp=await page.context().newCDPSession(page)
 await cdp.send('WebAuthn.enable')
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
 await page.goto(server.url+'/workspace/')
 await page.getByLabel('Display name').fill('Isolated '+label)
 await page.getByRole('button',{name:'Create workspace account',exact:true}).click()
 await page.getByText('No organizations yet').waitFor()
 const {user:{id:account}}=await post<{user:{id:string}}>(page,'/api/session')
 const {publicKeyJwk}=await post<Pick<Reader,'publicKeyJwk'>>(page,'/api/dwn/list')
 const reader:Reader={account,origin:server.url,publicKeyJwk,read:id=>post<Download>(page,'/api/dwn/read',{id})}
 const storage=async()=>{
  await page.goto(server.url+'/workspace/#/storage')
  await page.getByText('Exchange sealed packages',{exact:true}).click()
 }
 return {server,page,reader,storage}
}
async function grant(page:Page,id:string,bytes:number){
 const path='/api/dwn/grant'
 const digest=hash(['web5.command.v1',path,{id,bytes}])
 const ticket=await post<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>(page,'/api/auth/approve/options',{digest})
 const response=await page.evaluate(async opts=>(await navigator.credentials.get({
   publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
 const device=await browserProof(page,'approve',ticket.requestId,ticket.options.challenge,response)
 const {approvalId}=await post<{approvalId:string}>(page,'/api/auth/approve/verify',{requestId:ticket.requestId,response,...device})
 return post<Grant>(page,path,{id,bytes,approvalId})
}
try{
 await cp(join(import.meta.dir,'../apps/console/dist'),path('static'),{recursive:true})
 for(const label of ['owner','sender']){
  await writeFile(path(label+'.pub'),cli('zweb-authority','keygen',label+'.key'))
 }
 cli('zweb-seal','keygen','recipient.seed')
 const context={epoch:1,network:'test',object:crypto.randomUUID(),policy:'policy-1',purpose:'storage.record',version:1}
 await writeFile(path('ctx'),JSON.stringify(context))
 await writeFile(path('input'),plaintext)
 cli('zweb-seal','certify','owner.key','recipient.seed','ctx','device.cert')
 cli('zweb-seal','seal','sender.key','owner.pub','device.cert','ctx','input','record','pin')
 const expected=await readFile(path('record'))
 const id=recordID(expected.toString('base64url'))
 const pin=JSON.parse(await readFile(path('pin'),'utf8')) as string
 secrets.push(pin,context.object)
 await writeFile(path('wrong-pin'),JSON.stringify('0'.repeat(96)))
 const source=await wallet('source')
 const peer=await wallet('replica')
 await source.storage()
 const owner=source.page
 const upload=owner.getByRole('button',{name:'Upload sealed envelope'})
 await owner.getByLabel('Sealed envelope',{exact:true}).setInputFiles(path('record'))
 await owner.getByLabel('Upload checkpoint').setInputFiles(path('wrong-pin'))
 await upload.click()
 await owner.getByText(/Checkpoint mismatch/).waitFor()
 // A matching checkpoint cannot make an unknown profile or extra key material valid.
 const envelope=JSON.parse(expected.toString())
 assert.equal(envelope.encapsulation.length,1088*2)
 assert.equal(envelope.signature.length,3309*2)
 for(const change of [
  {profile:envelope.profile.replace('aes256gcm/1','aes256gcm/2')},
  {encapsulation:'00'.repeat(32)+envelope.encapsulation},
  {signature:'00'.repeat(64)+envelope.signature}
 ]){
  const unknown=Buffer.from(JSON.stringify({...envelope,...change}))
  const checkpoint=Buffer.from(JSON.stringify(new Bun.CryptoHasher('sha384').update(unknown).digest('hex')))
  await owner.getByLabel('Sealed envelope',{exact:true}).setInputFiles({name:'unknown',buffer:unknown,mimeType:'application/json'})
  await owner.getByLabel('Upload checkpoint').setInputFiles({name:'checkpoint',buffer:checkpoint,mimeType:'application/json'})
  await upload.click()
  await owner.getByText(/Expected a sealed ML-KEM-768/).waitFor()
 }
 assert.equal((await post<{usedBytes:number}>(owner,'/api/dwn/list')).usedBytes,0)
 await owner.getByLabel('Sealed envelope',{exact:true}).setInputFiles(path('record'))
 await owner.getByLabel('Upload checkpoint').setInputFiles(path('pin'))
 const [write]=await Promise.all([owner.waitForResponse('**/api/dwn/write'),upload.click()])
 assert.equal(write.status(),200)
 const sent=write.request().postDataJSON()
 assert.deepEqual(Object.keys(sent).sort(),['approvalId','ciphertext'])
 assert.equal(sent.ciphertext,expected.toString('base64url'))
 await owner.getByText(/Sealed envelope saved/).waitFor()
 const destination={...peer.reader,grant:await grant(peer.page,id,expected.length)}
 const result=await migrateReplicas(id,[source.reader],[destination],{sources:1,targets:1})
 assert.ok(result.met)
 await owner.close()
 await source.server.close()
 for(const file of ['record','input','device.cert','sender.key','owner.key'])await rm(path(file))
 await peer.storage()
 await peer.page.getByLabel('Stored record').selectOption(id)
 const download=peer.page.getByRole('button',{name:'Download sealed envelope'})
 await peer.page.getByLabel('Restore checkpoint').setInputFiles(path('wrong-pin'))
 await download.click()
 await peer.page.getByText(/Checkpoint mismatch/).waitFor()
 await peer.page.getByLabel('Restore checkpoint').setInputFiles(path('pin'))
 const [file]=await Promise.all([peer.page.waitForEvent('download'),download.click()])
 await file.saveAs(path('sealed'))
 assert.deepEqual(await readFile(path('sealed')),expected)
 cli('zweb-seal','restore','recipient.seed','sender.pub','owner.pub','ctx','sealed','pin','output')
 assert.deepEqual(await readFile(path('output')),plaintext)
 assert.deepEqual(errors,[])
 console.log('ML-KEM-768 envelope verified across two DWNs, provider loss, pinned browser download and offline recipient restore.')
}finally{
 await browser.close()
 await Promise.all(services.map(s=>s.close()))
 await rm(root,{recursive:true,force:true})
}
