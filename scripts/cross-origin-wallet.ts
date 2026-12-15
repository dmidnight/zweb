// Separate HTTPS sites exercise genuinely different WebAuthn RP IDs. Chromium
// routes only these reserved names to loopback and accepts only the disposable
// certificate's SPKI outside its normal trust store. No OS trust-store changes.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {createHash,X509Certificate} from 'node:crypto'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {createServer} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Page} from 'playwright'
import {launchLocal} from './local.ts'
import {authState,client,device} from './native-test.ts'

const loopback='127.0.0.1'
const names=['mac.test','phone.test','relay.test']
const root=await mkdtemp(join(tmpdir(),'zw-rp-'))
const resources=new Set<{close:()=>Promise<void>}>()
const violations=new Set<string>()
const calls=new Set<string>()
const allowed=new Set<string>()
const privateName=crypto.randomUUID()
const sensitive:string[]=[privateName]
const profile=Bun.argv.includes('--optimized')?'release':'debug'
const binary=join(import.meta.dir,'../backend/target',profile,'web5')
function keep<T extends {close:()=>Promise<void>}>(item:T){
  resources.add(item)
  return item
}
async function stop(item:{close:()=>Promise<void>}){
  await item.close()
  resources.delete(item)
}
async function certificates(){
  const pem=join(root,'tls.pem'),key=join(root,'tls.key')
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+names[0],
    '-addext','subjectAltName='+names.map(host=>'DNS:'+host).join(','),'-keyout',key,'-out',pem],{stdio:'ignore'})
  const cert=await readFile(pem)
  const spki=new X509Certificate(cert).publicKey.export({type:'spki',format:'der'})
  return {pin:createHash('sha256').update(spki).digest('base64'),tls:{cert,key:await readFile(key)}}
}
function freePort(){
  return new Promise<number>((resolve,reject)=>{
    const server=createServer()
    server.on('error',reject).listen(0,loopback,()=>{
      const address=server.address()
      assert(address&&typeof address!=='string')
      server.close(()=>resolve(address.port))
    })
  })
}

// Terminate local TLS while preserving the real browser's CORS preflight
// and Host/Origin headers for Rust. Only the two sealed-message paths exist.
function front(name:string,port:number,tls:Awaited<ReturnType<typeof certificates>>['tls'],mail=false){
  const server=Bun.serve({hostname:loopback,port:0,tls,development:false,async fetch(request):Promise<Response>{
    const {host,pathname,search}=new URL(request.url)
    const method=request.method,headers=request.headers
    const origin=headers.get('origin')??''
    const pathOK=mail?allowed.has(origin)&&['POST','OPTIONS'].includes(method)&&
      /^\/api\/edge\/relay\/(put|get)$/.test(pathname):
      method==='GET'&&(pathname==='/'||pathname.startsWith('/assets/')||
        ['/mark.svg','/wallet-worker.js','/manifest.webmanifest','/favicon.ico'].includes(pathname))
    if(host!==name+':'+server.port||search||!pathOK||headers.has('cookie')||headers.has('authorization')){
      violations.add('Unexpected request, destination or ambient credentials.')
      return new Response(null,{status:403})
    }
    const body=method==='POST'?await request.text():undefined
    if(body&&sensitive.some(text=>body.includes(text))){
      violations.add('Private pairing data sent to relay.')
      return new Response(null,{status:400})
    }
    const forwarded=new Headers({host})
    for(const key of ['origin','content-type','access-control-request-method','access-control-request-headers']){
      if(headers.has(key))forwarded.set(key,headers.get(key)!)
    }
    const reply=await fetch('http://'+loopback+':'+port+pathname,{headers:forwarded,body,method,redirect:'error'})
    if(mail){
      if(reply.headers.get('access-control-allow-origin')!==origin||reply.headers.has('set-cookie')||
        reply.headers.has('access-control-allow-credentials'))violations.add('Invalid relay CORS response.')
      if(reply.ok)calls.add(origin+' '+method+' '+pathname)
    }
    return reply
  }})
  return keep({url:'https://'+name+':'+server.port,close:async()=>{await server.stop(true)}})
}

const button=(page:Page,name:string)=>page.getByRole('button',{name,exact:true})
const click=(page:Page,name:string)=>button(page,name).click()
const field=(page:Page,name:string)=>page.getByLabel(name,{exact:true})
const identity=(page:Page)=>page.locator('code[aria-label="Wallet DID"]').innerText()
async function open(browser:Browser,url:string,relay:string){
  const page=await device(browser,url,'allow')
  page.on('pageerror',()=>violations.add('Uncaught wallet error.'))
  page.context().on('request',request=>{
    const origin=new URL(request.url()).origin
    if(origin!==url&&origin!==relay)violations.add('Unexpected network origin.')
  })
  await page.context().addCookies([{name:'ambient',url:relay,value:crypto.randomUUID(),secure:true,sameSite:'None'}])
  await page.goto(url)
  await page.waitForFunction(()=>window.isSecureContext&&!!navigator.serviceWorker.controller)
  return page
}
async function unlock(page:Page,rp:string,did:string){
  const prior=authState(page)
  assert.equal(prior.creates,1)
  assert.equal(prior.rpId,rp)
  assert(prior.credentialId)
  await click(page,'Lock wallet')
  await button(page,'Unlock wallet').waitFor()
  await page.reload()
  await click(page,'Unlock wallet')
  await page.getByRole('link',{name:'DID & keys',exact:true}).click()
  assert.equal(await identity(page),did)
  assert.deepEqual(authState(page),{...prior,assertions:prior.assertions+1})
}

try{
  const {pin,tls}=await certificates()
  const mac=keep(await client()),phone=keep(await client())
  const a=front(names[0],Number(new URL(mac.url).port),tls)
  const b=front(names[1],Number(new URL(phone.url).port),tls)
  allowed.add(a.url)
  allowed.add(b.url)
  const port=await freePort()
  const relay=front(names[2],port,tls,true)
  const node=keep(await launchLocal({binary,port,build:false,reuse:false,dataDir:join(root,'relay'),
    env:{PATH:Bun.env.PATH,HOME:root,TMPDIR:root,WEB5_ORIGIN:relay.url}}))
  assert(node.owned)
  const mappings=names.map(name=>'MAP '+name+' '+loopback)
  const browser=keep(await chromium.launch({args:['--no-proxy-server','--ignore-certificate-errors-spki-list='+pin,
    '--host-resolver-rules='+[...mappings,'MAP * ~NOTFOUND'].join(', ')]}))
  const source=await open(browser,a.url,relay.url)
  const target=await open(browser,b.url,relay.url)
  await field(source,'Display name').fill(privateName)
  await click(source,'Create wallet')
  const did=await identity(source)
  assert.match(did,/^did:zweb:solo:/)
  sensitive.push(did)
  await unlock(source,names[0],did)
  assert.equal(calls.size,0)
  await source.getByRole('link',{name:'Devices',exact:true}).click()
  await field(source,'Relay origin').fill(relay.url)
  await click(source,'Show pairing QR')
  const invite=await source.locator('.lw-invite textarea[readonly]').inputValue()
  const ticket=JSON.parse(invite)
  assert(ticket.did===did&&ticket.relay===relay.url&&ticket.gateway===null&&typeof ticket.secret==='string')
  sensitive.push(ticket.secret)
  const qr=await source.getByRole('img',{name:'Device link QR code'}).screenshot()
  await click(target,'Link this device')
  await target.locator('input[aria-label="Choose QR image"]').setInputFiles({name:'link.png',mimeType:'image/png',buffer:qr})
  await target.getByText(did,{exact:true}).waitFor()
  await click(target,'Request access')
  const code=await target.locator('output[aria-label="Comparison number"]').innerText()
  assert(/^\d{8}$/.test(code))
  await field(source,'Comparison number').fill(code)
  await click(source,'Approve device')
  await source.getByRole('heading',{name:'Device approved'}).waitFor()
  await click(target,'Create passkey')
  assert.equal(await identity(target),did)
  assert.notEqual(authState(source).credentialId,authState(target).credentialId)
  for(const origin of allowed){
    for(const path of ['get','put'])for(const method of ['OPTIONS','POST'])
      assert(calls.has(origin+' '+method+' /api/edge/relay/'+path),'Missing real relay request or preflight.')
  }
  await source.close()
  await stop(relay)
  await stop(node)
  await stop(a)
  await stop(mac)
  await stop(b)
  await stop(phone)
  await target.context().setOffline(true)
  await unlock(target,names[1],did)
  assert.deepEqual([...violations],[])
  console.log('Two HTTPS relying parties paired over a separate Rust relay. Offline unlock retained the same DID.')
}finally{
  try{await Promise.all([...resources].map(item=>item.close()))}
  finally{await rm(root,{recursive:true,force:true})}
}
