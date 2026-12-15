// Requires the compiled production console, debug wallet and release issuer binary.
import assert from 'node:assert/strict'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Page,type Browser} from 'playwright'
import {launchLocal,type LocalService} from './local.ts'
const root=await mkdtemp(join(tmpdir(),'age-proof-'))
const path=(s:string)=>join(root,s+'.json')
const birthDate='1990-03-07'
function issuer(op:string,out:string,input?:object){
 const proc=Bun.spawnSync([process.execPath,'scripts/proofs.ts',op,join(root,'issuer'),path(out)],{stdin:input?Buffer.from(JSON.stringify(input)):'ignore',timeout:150000})
 assert.equal(proc.exitCode,0,proc.stderr.toString())
}
const field=(p:Page,s:string)=>p.getByLabel(s,{exact:true})
const click=(p:Page,s:string)=>p.getByRole('button',{name:s,exact:true}).click()
const load=(p:Page,s:string,f:string)=>field(p,s).setInputFiles(path(f))
async function save(p:Page,name:string){
 const dl=p.waitForEvent('download')
 await click(p,'Save '+name)
 await (await dl).saveAs(path(name))
}
const messages:string[]=[]
let service:Pick<LocalService,"url"|"close">|undefined,browser:Browser|undefined
const standalone=Bun.argv.includes('--standalone')
async function standaloneService(){
 const output=await Bun.build({entrypoints:['main.tsx'],target:'browser',
  plugins:[{name:'standalone',setup(b){b.onResolve({filter:/^main.tsx$/},()=>({path:'main.tsx',namespace:'boot'}))
  b.onLoad({filter:/.*/,namespace:'boot'},()=>({
   contents:`import {createRoot} from 'react-dom/client'
    import Proofs from './apps/console/src/Proofs.tsx'
    import {restoreStorage} from './apps/console/src/device-keys.ts'
    const random=()=>crypto.getRandomValues(new Uint8Array(32)).toBase64({alphabet:'base64url',omitPadding:true})
    const id=random()
    await restoreStorage(id,random())
    createRoot(document.body).render(<Proofs user={{id}}/>)`,
   loader:'tsx',resolveDir:process.cwd()}))}}]})
 const script=output.outputs.find(f=>f.path.endsWith('.js'))
 assert(script)
 const server=Bun.serve({port:0,hostname:'127.0.0.1',fetch(r){
  const path=new URL(r.url).pathname
  if(path==='/')return new Response('<!doctype html><body><script type=module src=/main.js></script></body>',{headers:{'Content-Type':'text/html'}})
  if(path==='/main.js')return new Response(script,{headers:{'Content-Type':'text/javascript'}})
  if(/^\/assets\/(proof-worker.js|zweb_proofs.js|zweb_proofs_bg.wasm)$/.test(path))return new Response(Bun.file('apps/console/public'+path))
  return new Response(null,{status:404})
 }})
 return {url:server.url.origin,close:()=>server.stop()}
}
async function page(url:string){
 const p=await browser!.newPage({serviceWorkers:'block'})
 p.setDefaultTimeout(30000)
 p.on('pageerror',e=>console.warn(e.message))
 p.on('request',req=>messages.push(req.url(),req.postData()??''))
 if(standalone){await p.goto(url);return p}
 const cdp=await p.context().newCDPSession(p)
 await cdp.send('WebAuthn.enable')
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
  hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
 await p.goto(url+'/workspace/')
 await p.getByLabel('Display name').fill('Isolated browser')
 await click(p,'Create workspace account')
 await p.getByText('No organizations yet').waitFor()
 await p.goto(url+'/workspace/#/proofs')
 await p.getByRole('heading',{name:'Private proofs'}).waitFor()
 return p
}
try{
 issuer('init','issuer')
 issuer('offer','offer')
 const {pin}=await Bun.file(path('issuer')).json()
 service=standalone?await standaloneService():await launchLocal({port:0,reuse:false,build:false,dataDir:join(root,'wallet')})
 browser=await chromium.launch()
 const h=await page(service.url),v=await page(service.url)
 await click(h,'Enroll')
 await load(h,'Issuer offer','offer')
 await field(h,'Trusted issuer fingerprint').fill(pin)
 assert.equal(await h.locator('input[type="password"]').count(),0)
 await click(h,'Create blinded response')
 await save(h,'private-state')
 await save(h,'issuer-response')
 const response=await Bun.file(path('issuer-response')).json()
 issuer('issue','issued',{response,birthDate,validUntil:new Date(Date.now()+86400000).toISOString().slice(0,10)})
 await click(v,'Accept credential')
 await load(v,'Issued response','issued')
 await load(v,'Encrypted state','private-state')
 await click(v,'Seal credential')
 await v.getByText(/Could not complete this step/).waitFor()
 await click(h,'Accept credential')
 await load(h,'Issued response','issued')
 await load(h,'Encrypted state','private-state')
 assert.equal(await h.locator('input[type="password"]').count(),0)
 await click(h,'Seal credential')
 await save(h,'private-credential')
 async function challenge(){
  await load(v,'Issuer public key','issuer')
  await field(v,'Trusted issuer fingerprint').fill(pin)
  await field(v,'Purpose').fill('Access adult service')
  await click(v,'Create request')
  await save(v,'age-request')
 }
 await click(v,'Request proof')
 await challenge()
 await click(h,'Prove age')
 await load(h,'Verifier request','age-request')
 await field(h,'Expected verifier origin').fill(service.url)
 await click(h,'Review request')
 const encrypted=await Bun.file(path('private-credential')).json()
 assert.deepEqual(Object.keys(encrypted).sort(),['ciphertext','iv','profile'])
 assert.equal(encrypted.profile,'zweb.age.file/1')
 encrypted.ciphertext=(encrypted.ciphertext[0]==='a'?'b':'a')+encrypted.ciphertext.slice(1)
 await Bun.write(path('tampered'),JSON.stringify(encrypted))
 await load(h,'Encrypted credential','tampered')
 await click(h,'Generate proof')
 await h.getByText(/Could not complete this step/).waitFor()
 await load(h,'Encrypted credential','private-credential')
 assert.equal(await h.locator('input[type="password"]').count(),0)
 await click(h,'Generate proof')
 await save(h,'age-proof')
 await load(v,'Holder presentation','age-proof')
 await click(v,'Verify proof')
 await v.getByText(/Verified locally. Age 18 or older/).waitFor()
 await challenge()
 await load(v,'Holder presentation','age-proof')
 await click(v,'Verify proof')
 await v.getByText(/Could not complete this step/).waitFor()
 for(const secret of [birthDate,'19900307','master_secret\"\: \"']){
  assert(!messages.join('\n').includes(secret))
  assert(!(await Bun.file(path('age-proof')).text()).includes(secret))
 }
 console.log('Private age proof verified across two wallets. Replay under a new challenge failed.')
}finally{
 await browser?.close();await service?.close();await rm(root,{recursive:true,force:true})
}
