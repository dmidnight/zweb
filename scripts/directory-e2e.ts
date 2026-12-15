// Three real loopback peers. The publisher and the cold reader learn only the
// router's transport address. No hosted accounts, credentials or mDNS.
import assert from 'node:assert/strict'
import {generateKeyPairSync} from 'node:crypto'
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {chromium,type Browser,type Request} from 'playwright'
import {begin,parseInvitation} from '../apps/console/src/local-pair.ts'
import type {Wallet} from '../apps/console/src/local-vault.ts'
import {fingerprint} from '../packages/dwn/index.ts'
import {create,rotate} from '../packages/identity/index.ts'
import {hash} from '../packages/kernel/index.ts'
import {admin,deviceKey,genesis,verifyAuthority,type Authority} from '../packages/wallet/authority.ts'
import {publication,publish,resolve,verifyPublication,type Publication} from '../packages/wallet/directory.ts'
import {info,invoke} from '../packages/wallet/provider.ts'
import {launchLocal,type LocalService} from './local.ts'
import {authState,client,device} from './native-test.ts'

const secret=()=>crypto.getRandomValues(new Uint8Array(32))
const binary=join(import.meta.dir,'../backend/target',Bun.argv.includes('--optimized')?'release':'debug','web5')
const root=mkdtempSync(join(tmpdir(),'zweb-directory-'))
const overlay='test'+crypto.randomUUID().replaceAll('-','').slice(0,20)
const running:LocalService[]=[]
async function peer(name:string,bootstrap='',listen='/ip4/127.0.0.1/tcp/0'){
  const node=await launchLocal({port:0,binary,reuse:false,build:false,dataDir:join(root,name),
    env:{PATH:process.env.PATH,HOME:root,TMPDIR:root,ZWEB_NETWORK:'1',ZWEB_MODE:'server',
      ZWEB_MDNS:'0',ZWEB_OVERLAY:overlay,ZWEB_LISTEN:listen,ZWEB_BOOTSTRAP:bootstrap,ZWEB_EXTERNAL:''}})
  running.push(node)
  assert.ok(node.owned)
  return node.url
}

async function router(){
  // Provision a disposable libp2p transport key so we know the bootstrap peer
  // ID without logging into the administrative network/status endpoint.
  const {x,d}=generateKeyPairSync('ed25519').privateKey.export({format:'jwk'})
  assert.ok(x&&d)
  const pub=Buffer.from(x,'base64url')
  const dir=join(root,'router','discovery')
  mkdirSync(dir,{recursive:true,mode:0o700})
  writeFileSync(join(dir,'peer.key'),Buffer.concat([Buffer.of(8,1,18,64),Buffer.from(d,'base64url'),pub]),
    {mode:0o600,flag:'wx'})
  // Identity multihash of the protobuf public key, base58btc (leading 0 = 1).
  const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  let id='',n=BigInt('0x'+Buffer.concat([Buffer.of(36,8,1,18,32),pub]).toString('hex'))
  while(n){id=alphabet[Number(n%58n)]+id;n/=58n}
  const probe=Bun.listen({hostname:'127.0.0.1',port:0,socket:{data(){}}})
  const address='/ip4/127.0.0.1/tcp/'+probe.port
  probe.stop(true)
  const relay=await peer('router','',address)
  return {relay,bootstrap:address+'/p2p/1'+id}
}

async function lookup(gateway:string,expected:Publication,prior?:Publication){
  const deadline=AbortSignal.timeout(45000)
  const digest=hash(expected.descriptor)
  for(;;){
    try{
      const result=await resolve(gateway,expected.bundle.did,prior,deadline)
      if(result.digest===digest)return result
      assert.ok(prior&&result.digest===hash(prior.descriptor),'Unexpected service announcement')
    }catch(error){
      // During bootstrap there may be no route yet. Never retry bad proofs.
      if(!(error instanceof Error&&'status' in error&&[404,503].includes(Number(error.status))))throw error
    }
    deadline.throwIfAborted()
    await Bun.sleep(400)
  }
}

async function post(origin:string,url:string,body:unknown,status:number,extra:Record<string,string>={}){
  const response=await fetch(url,{method:'POST',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(15000),
    headers:{Origin:origin,'Content-Type':'application/json',...extra},body:JSON.stringify(body)})
  assert.equal(response.status,status,new URL(url).pathname+' returned '+response.status)
  assert.equal(response.headers.get('set-cookie'),null)
  assert.equal(response.headers.get('access-control-allow-credentials'),null)
  if(status===200)assert.equal(response.headers.get('access-control-allow-origin'),origin)
  return response.json()
}

async function checkPairing(relay:string,gateway:string,initial:Authority,seed:Wallet['seed'],descriptor:string){
  // Supply consent and persistence on the source. The receiver runs the built
  // wallet on its own static origin with a fresh virtual platform passkey.
  let authority=initial,approvals=0
  const wallet:Wallet={
    did:initial.bundle.did,name:'Source',locked:false,seed,files:secret(),
    get authority(){return authority},
    async confirm(){approvals++},
    async update(next){verifyAuthority(next,authority);authority=next},
    async rotate(){assert.fail('Pairing must not rotate the controller')},
    lock(){}
  }
  const stop=new AbortController()
  const signal=AbortSignal.any([stop.signal,AbortSignal.timeout(90000)])
  const app=await client()
  let browser:Browser|undefined
  try{
    const offer=await begin(wallet,relay,signal,gateway)
    const ticket=parseInvitation(offer.invitation)
    assert.equal(ticket.did,wallet.did)
    assert.equal(ticket.descriptor,descriptor)
    assert.equal(ticket.gateway,gateway)
    assert.equal(ticket.relay,relay)
    const [provider]=verifyAuthority(initial).policy.services
    assert.ok(!offer.invitation.includes(provider.origin)&&!offer.invitation.includes(provider.pin))
    browser=await chromium.launch()
    const page=await device(browser,app.url)
    const click=(name:string)=>page.getByRole('button',{name,exact:true}).click()
    const calls:Request[]=[]
    await page.route('**/*',route=>{
      const req=route.request(),url=new URL(req.url())
      if(url.origin===app.url&&req.method()==='GET')return route.continue()
      calls.push(req)
      if(![provider.origin,gateway,relay].includes(url.origin)||!url.pathname.startsWith('/api/edge/'))
        return route.abort()
      return route.continue()
    })
    // Cookies span localhost ports. A caller using credentials:include would
    // send this canary and the receiving node would reject the operation.
    await page.context().addCookies([{url:app.url,name:'session',value:'must-stay-local'}])
    await page.goto(app.url)
    await click('Link this device')
    await page.getByLabel('Pairing invitation').fill(offer.invitation)
    await page.getByText(gateway,{exact:true}).waitFor()
    assert.equal(calls.length,0,'Reading an invitation contacted a service before consent')
    await click('Request access')
    const comparison=await page.getByLabel('Comparison number').innerText()
    const review=await offer.review()
    assert.equal(comparison,review.comparison)
    const queries=calls.filter(req=>req.url()===gateway+'/api/edge/directory/resolve')
    assert.equal(queries.length,1)
    assert.deepEqual(queries[0].postDataJSON(),{did:wallet.did})
    assert.ok(!calls.some(req=>req.url().startsWith(provider.origin+'/')))
    await assert.rejects(review.approve(''))
    assert.equal(approvals,0)
    assert.equal(authority,initial)
    await review.approve(comparison)
    assert.equal(approvals,1)
    const {policy}=verifyAuthority(authority,initial)
    assert.equal(policy.devices.length,2)
    assert.equal(hash(policy.devices[1]),hash(admin(review.key)))
    const saved=await invoke(provider,authority,seed,'policy',{})
    assert.equal(hash(saved.authority),hash(authority))
    await click('Create passkey')
    await page.getByRole('button',{name:'Lock wallet'}).waitFor()
    assert.equal(authState(page).creates,1)
    await page.reload()
    await click('Unlock wallet')
    await page.getByRole('link',{name:'Storage providers',exact:true}).click()
    assert.ok(authState(page).assertions>0)
    const [reply]=await Promise.all([
      page.waitForResponse(r=>r.url()===provider.origin+'/api/edge/list'&&r.request().method()==='POST'),
      click('Sync providers')
    ])
    assert.equal(reply.status(),200)
    const signed=reply.request().postDataJSON()
    assert.equal(hash(signed.authority),hash(authority))
    assert.equal(hash(signed.device),hash(review.key))
    await page.getByText('Last sync verified',{exact:true}).waitFor()
    for(const req of calls){
      const headers=await req.allHeaders()
      assert.ok(!headers.cookie&&!headers.authorization,'Unexpected credentials in portable request')
      assert.equal(headers.origin,app.url)
      assert.ok(!req.url().includes(ticket.secret)&&!req.postData()?.includes(ticket.secret))
    }
    offer.cancel()
  }finally{
    stop.abort()
    await browser?.close()
    await app.close()
  }
}

try{
  const controller=secret(),successor=secret(),device=secret()
  const bundle=create(controller,successor),{did}=bundle
  const {relay,bootstrap}=await router()
  const publisher=await peer('publisher',bootstrap)
  const provider={origin:publisher,pin:fingerprint((await info(publisher)).publicKeyJwk)}
  const authority=genesis(bundle,controller,[admin(deviceKey(device))],[provider])
  await invoke(provider,authority,device,'policy',{})
  const first=publication(bundle,controller,[provider])
  const forged=structuredClone(first)
  forged.descriptor.body.services[0].origin=relay
  assert.throws(()=>verifyPublication(forged,did))
  const write=publisher+'/api/edge/directory/publish'
  await post(relay,write,{publication:forged},422)
  const accepted=await publish(publisher,first)

  // This gateway did not exist at publication time. It starts with an empty
  // database and receives neither the publisher address nor a controller pin.
  const gateway=await peer('reader',bootstrap)
  const read=gateway+'/api/edge/directory/resolve'
  const resolved=await lookup(gateway,first)
  assert.equal(resolved.document.id,did)
  assert.deepEqual(resolved.document.service,[{id:did+'#dwn-1',type:'DecentralizedWebNode',
    serviceEndpoint:publisher,pin:provider.pin}])
  const preflight=await fetch(read,{method:'OPTIONS',redirect:'error',credentials:'omit',
    headers:{Origin:relay,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'content-type'}})
  assert.equal(preflight.status,204)
  assert.equal(preflight.headers.get('access-control-allow-origin'),relay)
  assert.equal(preflight.headers.get('access-control-allow-methods'),'POST')
  await post(relay,read,{did},403,{Cookie:'session=unexpected'})
  await post(relay,read,{did},403,{Authorization:'Bearer unexpected'})
  const publicOnly=await post(relay,read,{did},200)
  assert.equal(hash(publicOnly),hash({publication:first}))
  await post(relay,publisher+'/api/edge/list',publicOnly,422)
  await checkPairing(relay,gateway,authority,device,accepted.digest)
  assert.equal(hash(await post(relay,read,{did},200)),hash(publicOnly),'Device grants leaked into discovery')

  const withdrawn=publication(bundle,controller,[],first)
  await publish(publisher,withdrawn)
  const cleared=await lookup(gateway,withdrawn,first)
  assert.equal(cleared.document.service,undefined)
  assert.equal(cleared.version,2)
  await post(relay,write,{publication:first},409)
  const fork=publication(bundle,controller,[provider],first)
  await post(relay,write,{publication:fork},409)
  assert.throws(()=>verifyPublication(fork,did,withdrawn))
  const rotated=publication(rotate(bundle,successor,secret()),successor,[provider],withdrawn)
  await publish(publisher,rotated)
  const current=await lookup(gateway,rotated,withdrawn)
  assert.notEqual(current.head,accepted.head)
  assert.equal(current.version,1)
  assert.deepEqual(current.services,[provider])
  await post(relay,write,{publication:withdrawn},409)
  console.log('Verified three-peer DID discovery, cross-origin pairing, passkey re-entry, signed DWN sync, withdrawal and rotation.')
}finally{
  await Promise.all(running.map(node=>node.close()))
  rmSync(root,{recursive:true,force:true})
}
