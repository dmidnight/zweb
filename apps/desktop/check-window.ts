// Opt-in macOS app-mode probe. A temporary copy of the compiled launcher
// serves a minimal static fixture and opens a fresh, disposable browser profile.
import {copyFileSync,mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {strict as assert} from 'node:assert'
import {chromium} from 'playwright'
import {browserPath,windowArgs} from './window.ts'
import {serveClient} from './window-static.ts'

const home=mkdtempSync(join(tmpdir(),'zweb-renderer-'))
const executable=join(import.meta.dir,'dist/Zweb.app/Contents/MacOS/Zweb')
const host=join(home,'Contents/MacOS/Zweb')
const dist=join(home,'Contents/Resources/apps/console/dist')
const challenge=crypto.randomUUID()
const outcome=Promise.withResolvers<boolean>()
let unexpectedRequests=0
const site=Bun.serve({hostname:'127.0.0.1',port:0,fetch(request){
  switch(new URL(request.url).pathname){
    case '/'+challenge+'/true': outcome.resolve(true);return new Response('OK')
    case '/'+challenge+'/false': outcome.resolve(false);return new Response('Unavailable')
    default:unexpectedRequests++;return new Response(null,{status:404})
  }
}})

// Run the actual packaged client separately with a virtual platform
// authenticator. No human enrollment or access to the user's profile.
async function checkOfflineWallet(){
  const resources=join(import.meta.dir,'dist/Zweb.app/Contents/Resources')
  const profile=join(home,'test-wallet')
  const hint='http://localhost:'+site.port
  const local=serveClient(resources,hint,0)
  try {
    const context=await chromium.launchPersistentContext(profile,{
      executablePath:browserPath(),headless:true,serviceWorkers:'allow',
      args:windowArgs(local.origin,profile).filter(arg=>!arg.startsWith('--user-data-dir='))
    })
    try {
      const page=context.pages()[0]??await context.newPage()
      page.setDefaultTimeout(20000)
      const unexpected=new Set<string>()
      context.on('request',request=>{
        const url=new URL(request.url())
        if(url.origin!==local.origin||url.pathname.startsWith('/api/'))unexpected.add(url.origin+url.pathname)
      })
      const cdp=await context.newCDPSession(page)
      await cdp.send('WebAuthn.enable')
      await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
        protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,
        isUserVerified:true,automaticPresenceSimulation:true
      }})
      await page.goto(local.origin)
      assert.equal(await page.locator('meta[name="zweb-node"]').getAttribute('content'),hint)
      await page.getByLabel('Display name').fill('Disposable desktop check')
      await page.getByRole('button',{name:'Create wallet',exact:true}).click()
      const did=page.locator('code[aria-label="Wallet DID"]')
      const original=await did.textContent()
      assert.match(original??'',/^did:zweb:solo:/)
      await page.waitForFunction(()=>!!navigator.serviceWorker?.controller)
      await context.setOffline(true)
      await page.reload()
      await page.getByRole('button',{name:'Unlock wallet',exact:true}).click()
      assert.equal(await did.textContent(),original)
      assert.equal(unexpectedRequests,0,'The desktop app contacted a suggested provider without consent')
      assert.deepEqual([...unexpected],[])
      console.log('A disposable virtual passkey created a DID and unlocked it after an offline reload without contacting a node.')
    } finally {await context.close()}
  } finally {await local.close()}
}
try {
  const reservation=Bun.serve({hostname:'127.0.0.1',port:0,fetch:()=>new Response(null,{status:404})})
  const walletPort=reservation.port
  await reservation.stop(true)
  mkdirSync(join(home,'Contents/MacOS'),{recursive:true})
  mkdirSync(join(dist,'assets'),{recursive:true})
  copyFileSync(executable,host)
  writeFileSync(join(dist,'index.html'),`<!doctype html><html><head><title>Zweb</title></head>
    <body>Checking local WebAuthn availability…<script src="/assets/prompt.js"></script></body></html>`)
  writeFileSync(join(dist,'assets/prompt.js'),`
    (async () => {
      let available=false
      try {
        available=location.origin==="http://localhost:${walletPort}" && window.isSecureContext &&
          await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
      } finally {
        await fetch("http://localhost:${site.port}/${challenge}/"+String(available),{mode:"no-cors",credentials:"omit"})
      }
    })()
  `)
  const child=Bun.spawn([host],{cwd:home,stderr:'inherit',stdout:'inherit',env:{
    WEB5_DESKTOP_HOME:home,ZWEB_DESKTOP_PORT:String(walletPort),PORT:String(site.port),HOME:process.env.HOME,USER:process.env.USER,
    LOGNAME:process.env.LOGNAME,PATH:'/bin:/usr/bin',TMPDIR:process.env.TMPDIR,
  }})
  const timeout=setTimeout(()=>outcome.resolve(false),30000)
  try {
    assert(await Promise.race([outcome.promise,child.exited.then(()=>false)]),
      'Desktop window did not report a built-in authenticator. Check Mac screen lock and passkey settings.')
    console.log('The isolated static Mac wallet reports a built-in user-verifying authenticator on localhost.')
  } finally {
    clearTimeout(timeout)
    if(child.exitCode===null&&!child.signalCode)child.kill('SIGTERM')
    await child.exited
  }
  await checkOfflineWallet()
} finally {
  await site.stop(true)
  rmSync(home,{recursive:true,force:true})
}
