// Isolated wallets on independent Rust service stacks. No production account,
// external provider, real authenticator, or existing data directory is used.
import assert from 'node:assert/strict'
import {cp,mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Page} from 'playwright'
import {deliveryProvider,fanout,fingerprint,recordID,type Grant,type RecordItem} from '../packages/dwn/index.ts'
import {sealFile,openFile,openManifest} from '../packages/dwn/drive.ts'
import {recoverReplicas,migrateReplicas,type Reader,type Download} from '../packages/dwn/replication.ts'
import {hash} from '../packages/kernel/index.ts'
import {launchLocal,type LocalService} from './local.ts'
import {browserProof} from './test-device.ts'

type Body=Record<string,unknown>
async function request<T>(page:Page,path:string,data:Body={},signal?:AbortSignal):Promise<T>{
  const origin=new URL(page.url()).origin
  const response=await page.request.post(origin+path,{data,headers:{Origin:origin},
    maxRedirects:0,timeout:5000})
  try {
    signal?.throwIfAborted()
    assert.equal(response.status(),200,path)
    return await response.json()
  } finally {await response.dispose()}
}

async function command<T>(page:Page,path:string,data:Body):Promise<T>{
  const digest=hash(['web5.command.v1',path,data])
  const ticket=await request<{requestId:string,options:PublicKeyCredentialRequestOptionsJSON}>(
    page,'/api/auth/approve/options',{digest})
  const response=await page.evaluate(async opts=>(await navigator.credentials.get({
    publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
  const proof=await browserProof(page,'approve',ticket.requestId,ticket.options.challenge,response)
  const {approvalId}=await request<{approvalId:string}>(page,'/api/auth/approve/verify',{requestId:ticket.requestId,response,...proof})
  return request<T>(page,path,{...data,approvalId})
}

const root=await mkdtemp(join(tmpdir(),'zrep-'))
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const services:LocalService[]=[]
const browser=await chromium.launch()
const staticDir=join(root,'static')
async function start(name:string,port=0){
  const service=await launchLocal({port,binary,reuse:false,build:false,dataDir:join(root,name),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,WEB5_STATIC_DIR:staticDir}})
  services.push(service)
  assert.ok(service.owned)
  return service
}
async function register(name:string){
  const server=await start(name)
  const page=await browser.newPage({serviceWorkers:'block'})
  const origin=server.url
  await page.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort())
  const cdp=await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(origin+'/workspace/')
  await page.getByLabel('Display name').fill('Replication '+name)
  await page.getByRole('button',{name:'Create workspace account',exact:true}).click()
  await page.getByText('No organizations yet').waitFor()
  const {user:{id:account}}=await request<{user:{id:string}}>(page,'/api/session')
  const {publicKeyJwk}=await request<Pick<Reader,'publicKeyJwk'>>(page,'/api/dwn/list')
  assert.equal(publicKeyJwk.kty,'AKP')
  assert.equal(publicKeyJwk.alg,'ML-DSA-65')
  const reader:Reader={origin,account,publicKeyJwk,read:(id,signal)=>request<Download>(page,'/api/dwn/read',{id},signal)}
  const destination=async(id:string,bytes:number)=>({...reader,grant:await command<Grant>(page,'/api/dwn/grant',{id,bytes})})
  return {server,page,reader,destination}
}
try {
  await cp(join(import.meta.dir,'../apps/console/dist'),staticDir,{recursive:true})
  const a=await register('primary'),b=await register('mirror'),c=await register('replacement')
  const all=[a,b,c]
  assert.equal(new Set(all.map(t=>fingerprint(t.reader.publicKeyJwk))).size,3)
  // The replica nodes receive only opaque records. An inline file keeps the
  // quorum and billing tests independent of the manifest's chunking policy.
  const bytes=crypto.getRandomValues(new Uint8Array(3072))
  const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
  const sealed=await sealFile(key,a.reader.account,new File([bytes],'private.bin'))
  assert.equal(sealed.length,1)
  const [ciphertext]=sealed
  const id=recordID(ciphertext),size=Buffer.from(ciphertext,'base64url').length
  const sources=[a.reader,b.reader]
  const initial=await Promise.all([a,b].map(async t=>deliveryProvider(t.reader,(await t.destination(id,size)).grant)))
  assert.equal((await fanout(ciphertext,initial,2)).met,true)
  assert.equal((await recoverReplicas(id,sources,2)).receipts.length,2)

  await a.server.close()
  await assert.rejects(recoverReplicas(id,sources,2),/Insufficient/)
  const target=await c.destination(id,size)
  await assert.rejects(migrateReplicas(id,sources,[target],{sources:2,targets:1}),/Insufficient/)
  const stats=(page:Page)=>request<{usedBytes:number,head:number}>(page,'/api/dwn/list')
  assert.equal((await stats(c.page)).usedBytes,0)
  // A signed delivery acknowledgment alone cannot count as a confirmed copy.
  const noRead={...target,read:async()=>{throw Error('Read session unavailable.')}}
  const partial=await migrateReplicas(id,sources,[noRead],{sources:1,targets:1})
  assert.equal(partial.met,false)
  assert.deepEqual(partial.failed,[c.reader.origin])
  assert.equal((await stats(c.page)).usedBytes,size)
  const result=await migrateReplicas(id,sources,[await c.destination(id,size)],{sources:1,targets:1})
  assert.deepEqual(result.unavailable,[a.reader.origin])
  assert.equal(result.met,true)
  const signed=result.receipts[0]
  assert.equal(signed.body.origin,c.reader.origin)
  // Repeating with a fresh grant after a lost acknowledgment never double-charges.
  const repeat=await migrateReplicas(id,sources,[await c.destination(id,size)],{sources:1,targets:1})
  assert.deepEqual(repeat.receipts,[signed])
  assert.equal((await stats(c.page)).usedBytes,size)
  assert.equal((await stats(c.page)).head,1)

  await b.server.close()
  await c.server.close()
  const restarted=await start('replacement',Number(new URL(c.reader.origin).port))
  assert.equal(restarted.url,c.reader.origin)
  const restored=await recoverReplicas(id,[c.reader],1)
  assert.deepEqual(restored.receipts,[signed])
  await assert.rejects(openManifest(key,c.reader.account,id,restored.ciphertext))
  const manifest=await openManifest(key,a.reader.account,id,restored.ciphertext)
  assert.equal(manifest.name,'private.bin')
  const file=await openFile(key,a.reader.account,manifest,async()=>{throw Error('Unexpected chunk')})
  assert.deepEqual(new Uint8Array(await file.arrayBuffer()),bytes)
  const tombstone=await command<RecordItem>(c.page,'/api/dwn/delete',{id})
  assert.equal(tombstone.deleted,true)
  await assert.rejects(recoverReplicas(id,[c.reader],1),/Insufficient/)
  console.log('Verified three isolated Rust storage stacks, quorum loss, approved migration, duplicate retry, restart recovery and deletion.')
} finally {
  await browser.close()
  await Promise.all(services.map(s=>s.close()))
  await rm(root,{recursive:true,force:true})
}
