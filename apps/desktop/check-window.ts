// Opt-in macOS app-mode smoke check. Never connect to the user's wallet.
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {strict as assert} from 'node:assert'

const home=mkdtempSync(join(tmpdir(),'web5-renderer-'))
const host=join(import.meta.dir,'dist/Zweb.app/Contents/MacOS/Zweb')
const challenge=crypto.randomUUID()
const outcome=Promise.withResolvers<boolean>()
const site=Bun.serve({hostname:'127.0.0.1',port:0,fetch(request){
  switch(new URL(request.url).pathname){
    case '/api/health': return Response.json({profile:'zweb.wallet/1'})
    case '/api/ready': return Response.json({ready:true})
    case '/': return new Response(`<!doctype html><title>Zweb</title>
      <p>Checking desktop WebAuthn availability…</p>
      <script>
        (async () => {
          let available = false
          try {
            available = window.isSecureContext && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
          } finally { await fetch("/${challenge}/"+String(available)) }
        })()
      </script>`,
      {headers:{'Content-Type':'text/html','Cache-Control':'no-store'}})
    case '/'+challenge+'/true': outcome.resolve(true);return new Response('OK')
    case '/'+challenge+'/false': outcome.resolve(false);return new Response('Unavailable')
    default:return new Response(null,{status:404})
  }
}})
try {
  const child=Bun.spawn([host],{cwd:home,stderr:'inherit',stdout:'inherit',env:{
    WEB5_DESKTOP_HOME:home,PORT:String(site.port),HOME:process.env.HOME,USER:process.env.USER,
    LOGNAME:process.env.LOGNAME,PATH:'/bin:/usr/bin',TMPDIR:process.env.TMPDIR,
  }})
  const timeout=setTimeout(()=>outcome.resolve(false),30000)
  try {
    assert(await Promise.race([outcome.promise,child.exited.then(()=>false)]),
      'Desktop window did not report a built-in authenticator. Check Mac screen lock and passkey settings.')
    console.log('The desktop browser reports a built-in user-verifying authenticator on localhost.')
  } finally {
    clearTimeout(timeout)
    if(child.exitCode===null&&!child.signalCode)child.kill('SIGTERM')
    await child.exited
  }
} finally {
  await site.stop(true)
  rmSync(home,{recursive:true,force:true})
}
