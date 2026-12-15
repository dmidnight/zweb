// CI uses disposable services. The interactive staging drill requires an explicit flag.
import {strict as assert} from 'node:assert'
import {mkdtempSync, mkdirSync, readFileSync, copyFileSync, chmodSync, rmSync, existsSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {join, resolve} from 'node:path'
import {randomBytes,randomUUID, X509Certificate} from 'node:crypto'
import {connect,createServer} from 'node:net'
import {relay, type Config} from './custody-relay.ts'
import {launchLocal} from './local.ts'
import {client} from './decisive-client.ts'

const root=mkdtempSync('/tmp/zwc-')
const binary=resolve(import.meta.dir,'../backend/target',process.argv.includes('--optimized')?'release':'debug','web5')
const host='127.0.0.1'
const env:Record<string,string>={PATH:process.env.PATH!,WEB5_REQUIRE_CUSTODY:'1'}
const shutdown:(()=>Promise<void>)[]=[]
const port=()=>new Promise<number>((ok,fail)=>{
  const socket=createServer()
  socket.on('error',fail)
  socket.listen(0,host,()=>{
    const addr=socket.address()
    if (!addr || typeof addr==='string') throw Error('Expected TCP socket')
    socket.close(()=>ok(addr.port))
  })
})
function certificate(id:string) {
  const cert=join(root,id+'.pem'),key=join(root,id+'.key')
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+id,
    '-addext','subjectAltName=DNS:'+id,'-keyout',key,'-out',cert],{stdio:'ignore'})
  chmodSync(key,0o600)
  return {cert,key,pin:new X509Certificate(readFileSync(cert)).fingerprint256}
}
// A witness sends one reply and closes immediately. Exercise several TLS
// records in both directions and verify the final bytes survive a slow reader.
async function checkDrain(accept:Config,dial:Config){
  const socket=join(root,'echo'),bridge=join(root,'reader'),assigned=await port()
  const expected=randomBytes(256*1024+7)
  const server=createServer(stream=>{
    const chunks:Buffer[]=[]
    let size=0
    stream.on('error',()=>stream.destroy())
    stream.on('data',(chunk:Buffer)=>{
      size+=chunk.length
      if(size>expected.length){stream.destroy();return}
      chunks.push(chunk)
      if(size===expected.length)stream.end(Buffer.concat(chunks))
    })
  })
  await new Promise<void>((ok,fail)=>server.once('error',fail).listen(socket,ok))
  const close=await relay({...accept,socket,port:assigned})
  try{
    const disconnect=await relay({...dial,socket:bridge,port:assigned})
    try{
      const received=await new Promise<Buffer>((ok,fail)=>{
        const chunks:Buffer[]=[]
        const client=connect(bridge)
        client.on('error',fail)
        client.setTimeout(15000,()=>client.destroy(Error('Relay drain timeout')))
        client.on('data',(chunk:Buffer)=>chunks.push(chunk))
        client.on('close',()=>ok(Buffer.concat(chunks)))
        client.once('connect',()=>{
          client.pause()
          client.write(expected)
          setTimeout(()=>client.resume(),100)
        })
      })
      assert.equal(received.length,expected.length,'Truncated relay response')
      assert(received.equals(expected),'Relay changed response bytes')
    }finally{await disconnect()}
  }finally{await close();server.close()}
}
async function setup(role:'custody'|'witness') {
  const remote=join(root,role),local=join(root,'wallet-'+role)
  for (const path of [remote,local]) mkdirSync(path,{mode:0o700})
  const socket=join(remote,'s'),bridge=join(local,'s'),suffix=role==='custody'?'client.json':'s.client'
  const prefix='WEB5_'+role.toUpperCase()
  env[prefix+'_SOCKET']=bridge
  const serverEnv={PATH:env.PATH,[prefix+'_DIR']:join(root,role+'-store'),[prefix+'_SOCKET']:socket}
  let service:Bun.Subprocess
  async function start(){
    service=Bun.spawn([binary,role],{env:serverEnv,stdout:'ignore',stderr:'inherit'})
    for(let i=0;i<100;i++){
      if(service.exitCode!==null) throw Error(role+' failed')
      if(existsSync(socket) && Bun.spawnSync([binary,role,'check'],{env:serverEnv}).success) return
      await Bun.sleep(50)
    }
    throw Error(role+' startup timed out')
  }
  async function stop(){
    if(service && service.exitCode===null){service.kill();await service.exited}
  }
  shutdown.push(stop)
  await start()
  copyFileSync(join(remote,suffix),join(local,suffix))
  chmodSync(join(local,suffix),0o600)
  if (role==='witness') env.WEB5_WITNESS_PIN=JSON.parse(readFileSync(join(local,suffix),'utf8')).pin
  const server=certificate(role), wallet=certificate(role+'-client'), assigned=await port()
  const accept:Config={mode:'listen',host,port:assigned,name:role,socket,cert:server.cert,key:server.key,peer:wallet.pin,ca:wallet.cert}
  const dial:Config={mode:'connect',host,port:assigned,name:role,socket:bridge,cert:wallet.cert,key:wallet.key,peer:server.pin,ca:server.cert}
  if(role==='witness')await checkDrain(accept,dial)
  shutdown.push(await relay(accept))
  const check=async(socket:string)=>{
    const probe=Bun.spawn([binary,role,'check'],{env:{...env,[prefix+'_SOCKET']:socket},stdout:'ignore',stderr:'ignore'})
    return await probe.exited===0
  }
  const bad=join(local,'wrong')
  if(role==='witness') copyFileSync(join(local,suffix),bad+'.client')
  const close=await relay({...dial,socket:bad,peer:wallet.pin})
  assert(!await check(bad),'Incorrect server certificate pin was accepted')
  await close()
  const rejectedPort=await port()
  const wrongServer=await relay({...accept,port:rejectedPort,peer:server.pin})
  const wrongSocket=join(local,'client')
  if(role==='witness') copyFileSync(join(local,suffix),wrongSocket+'.client')
  const wrongClient=await relay({...dial,port:rejectedPort,socket:wrongSocket})
  assert(!await check(wrongSocket),'Incorrect client certificate pin was accepted')
  await wrongClient()
  await wrongServer()
  shutdown.push(await relay(dial))
  assert(await check(bridge),'Pinned transport failed for '+role)
  return {role,start,stop,check:()=>check(bridge)}
}

const staging=process.argv.includes('--staging')
function operator(role:'custody'|'witness') {
  const name='WEB5_'+role.toUpperCase()+'_SOCKET'
  const socket=process.env[name]
  assert(socket && socket.startsWith('/'),'Supply a staging socket for '+role)
  env[name]=socket
  const confirm=async (action:string)=>{
    const response=prompt('Have the independent '+role+' operator '+action+' their staging service. Enter DONE when confirmed.')
    assert.equal(response,'DONE','Operator confirmation required')
  }
  return {
    role, stop:()=>confirm('stop'),start:()=>confirm('restart'),
    check:async()=>await Bun.spawn([binary,role,'check'],{env,stdout:'ignore',stderr:'ignore'}).exited===0
  }
}

try {
  assert(existsSync(binary),'Build the Rust wallet first')
  const run=()=>launchLocal({env,port:0,dataDir:join(root,'wallet'),binary})
  await assert.rejects(run(),/explicit custody/)
  if (staging) {
    assert(process.stdin.isTTY && process.stdout.isTTY,'Staging drill requires a terminal')
    const pin=process.env.WEB5_WITNESS_PIN
    assert(pin && /^sha256:[a-f0-9]{64}$/.test(pin),'Supply the independent staging witness pin')
    env.WEB5_WITNESS_PIN=pin
    assert.equal(prompt('This writes two synthetic journals to the staging witness. Type STAGING only for disposable services.'),'STAGING')
  }
  const signer=staging?operator('custody'):await setup('custody')
  await assert.rejects(run(),/explicit custody/)
  const witness=staging?operator('witness'):await setup('witness')
  const service=await run()
  shutdown.push(service.close)
  const owner=client(service.url)
  await owner.auth('register',{name:'Custody drill'})
  for (const node of [signer,witness]) {
    const {book}=await owner.signed('create',{name:'Custody recovery '+node.role})
    const {realm,head}=book
    await node.stop()
    assert(await (node===signer?witness:signer).check(),'The other custodian must remain available')
    assert(!await node.check(),'Stopped '+node.role+' remained reachable')
    const input={realm,head,id:randomUUID(),cmd:{type:'design.draft',draftId:'probe-'+node.role,
      definition:JSON.parse(readFileSync(join(import.meta.dir,'../examples/fourth-catalog.json'),'utf8')),process:'catalog-entry'}}
    await assert.rejects(owner.signed('command',input),/503/)
    await node.start()
    assert(await node.check())
    const prior=await owner.post('/api/org/read',{realm})
    assert.equal(prior.book.head,head,'Unwitnessed write published')
    const next=await owner.signed('command',input)
    assert.notEqual(next.book.head,head)
    console.log(node.role,'loss blocked an approved journal write and restart preserved continuity')
  }
  if (staging) console.log('Staging outage checks passed. Retain independent operator records for topology verification.')
  else console.log('Pinned mTLS drill passed on loopback. Independent administration requires separate hosts.')
} finally {
  for (const stop of shutdown.reverse()) await stop()
  rmSync(root,{recursive:true,force:true})
}
