// Run with Bun, Playwright Chromium/WebKit and OpenSSL 3.5+ for an
// independent check of the exact pure ML-DSA bytes leaving each browser.
import {strict as assert} from 'node:assert'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {chromium,webkit} from 'playwright'

const root = resolve(import.meta.dir,'../../apps/console')
const build = await Bun.build({entrypoints:[join(root,'src/device-signature.ts')],target:'browser'})
assert(build.success)
const shared = await Bun.build({entrypoints:[resolve(root,'../../packages/pq/index.ts')],target:'browser',minify:true})
assert(shared.success && shared.outputs.length===1)
const workerRoutes = new Set(['/assets/device_signature.js','/assets/device_signature_bg.wasm','/assets/device_worker.js'])
const policy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'none'; object-src 'none'"
const server = Bun.serve({
  hostname:'127.0.0.1', port:0,
  fetch(req) {
    const path = new URL(req.url).pathname
    const headers = {'Content-Security-Policy':policy}
    if (path === '/') return new Response('<title>Device signature test</title>',{headers:{...headers,'Content-Type':'text/html'}})
    if (path === '/device.js') return new Response(build.outputs[0],{headers:{...headers,'Content-Type':'text/javascript'}})
    if (path === '/pq.js') return new Response(shared.outputs[0],{headers:{...headers,'Content-Type':'text/javascript'}})
    if (workerRoutes.has(path)) return new Response(Bun.file(join(root,'public',path)),{headers})
    return new Response('Missing',{status:404})
  }
})
const dir = mkdtempSync(join(tmpdir(),'zweb-device-verify-'))
const openssl = Bun.which('openssl')
const challenge = [122,119,101,98,0,255,128,33,0]
let previous:string | undefined
try {
  assert(openssl,'OpenSSL 3.5+ required')
  const verifier = await import(join(root,'public/assets/device_signature.js'))
  await verifier.default({module_or_path:await Bun.file(join(root,'public/assets/device_signature_bg.wasm')).arrayBuffer()})
  for (const engine of [chromium,webkit]) {
    const browser = await engine.launch()
    try {
      const page = await browser.newPage()
      await page.goto(server.url.toString())
      const pair = await page.evaluate(async data=>{
        const path = '/device.js'
        const mod: typeof import('../../apps/console/src/device-signature.ts') = await import(path)
        const seed = new Uint8Array(32).fill(42) // public test vector only
        const message = new Uint8Array(data)
        const [key,sig] = await Promise.all([mod.devicePublic(seed),mod.signDevice(seed,message)])
        const sharedPath='/pq.js'
        const sync: typeof import('../../packages/pq/index.ts')=await import(sharedPath)
        const expected=sync.sign(seed,message)
        if (!sync.verify(key,message,sig)||sync.verify(key,message.slice(1),sig)||
            !sync.verify(sync.pub(seed),message,sig)||expected.some((v,i)=>v!==sig[i]))
          throw Error('Synchronous ML-DSA does not match worker output')
        if (seed.some(x=>x!==42) || message.length!==data.length) throw Error('Input buffer changed')
        seed.fill(0)
        for (const bad of [seed,new Uint8Array(31),new Uint8Array(33)]) {
          let rejected = false
          try { await mod.signDevice(bad,message) } catch { rejected = true }
          if (!rejected) throw Error('Invalid seed accepted')
        }
        return {key:Array.from(key),sig:Array.from(sig)}
      },challenge)
      assert.equal(pair.key.length,1952)
      assert.equal(pair.sig.length,3309)
      const check = (data:number[]) => verifier.verify_device(Uint8Array.from(pair.key),Uint8Array.from(data),Uint8Array.from(pair.sig))
      assert.equal(check(challenge),true)
      assert.equal(check(challenge.slice(1)),false)
      const bytes = JSON.stringify(pair)
      if (previous) assert.equal(bytes,previous,'Different ML-DSA outputs for the same test vector')
      previous = bytes
      // RFC 9881 SubjectPublicKeyInfo ML-DSA-65 (no parameters).
      const header = Buffer.from('308207b2300b0609608648016503040312038207a100','hex')
      writeFileSync(join(dir,'public.der'),Buffer.concat([header,Buffer.from(pair.key)]))
      writeFileSync(join(dir,'signature'),Buffer.from(pair.sig))
      function verify(message:number[]) {
        writeFileSync(join(dir,'message'),Buffer.from(message))
        return Bun.spawnSync([openssl!,'pkeyutl','-verify','-rawin','-pubin','-keyform','DER',
          '-inkey','public.der','-sigfile','signature','-in','message'],{cwd:dir,stdin:'ignore'})
      }
      assert(verify(challenge).success,'OpenSSL rejected device signature')
      const mismatch = verify(challenge.slice(1))
      assert.equal(mismatch.exitCode,1)
      assert.match(mismatch.stdout.toString(),/Signature Verification Failure/i)
      console.log(engine.name(),'ML-DSA-65 worker passed OpenSSL verification and negative checks.')
    } finally {
      await browser.close()
    }
  }
} finally {
  server.stop(true)
  rmSync(dir,{recursive:true,force:true})
}
