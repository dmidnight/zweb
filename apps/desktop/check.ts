// Exercise the compiled launcher, outside the project, with no real wallet.
import {existsSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {strict as assert} from 'node:assert'

const home=mkdtempSync(join(tmpdir(),'web5-desktop-'))
const cmd=join(import.meta.dir,'dist/Zweb.app/Contents/MacOS/Zweb')
const service=join(home,'profile','service')
async function check(extra:Record<string,string>={},workspace=false){
  const run=Bun.spawn([cmd,'--check',...(workspace?['--workspace']:[])],{
    cwd:home,
    env:{HOME:home,WEB5_DESKTOP_HOME:join(home,'profile'),PATH:'/usr/bin:/bin:/usr/sbin:/sbin',PORT:workspace?'0':'4180',TMPDIR:home,...extra},
    stderr:'pipe',stdout:'pipe'
  })
  const [status,message,error]=await Promise.all([run.exited,new Response(run.stdout).text(),new Response(run.stderr).text()])
  return {status,message,error}
}
async function checkOffline(){
  for(const hostname of ['127.0.0.1','::1']){
    let contacts=0
    const listener=Bun.serve({hostname,port:0,fetch(){
      contacts++
      return new Response('<title>Untrusted</title>',{headers:{'Content-Type':'text/html'}})
    }})
    try {
      const port=String(listener.port)
      const {status,message,error}=await check({PORT:port})
      assert.equal(status,0,error)
      assert.match(message,/Desktop wallet is ready at http:\/\/localhost:\d+/)
      assert(!existsSync(service),'Local identity tried to start a workspace')
      const collision=await check({ZWEB_DESKTOP_PORT:port})
      assert.notEqual(collision.status,0,'Launcher accepted an occupied wallet port')
      assert.equal(contacts,0,'Launcher contacted another listener before the user selected a node')
    } finally {await listener.stop(true)}
  }
  console.log('Packaged wallet needs no node and refuses occupied IPv4 and IPv6 loopback ports.')
}
async function checkHosted(){
  const cert=join(home,'localhost.pem'),key=join(home,'localhost.key')
  writeFileSync(join(home,'tls.cnf'),'[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
  execFileSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-nodes','-config','tls.cnf',
    '-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert],{cwd:home,stdio:'ignore'})
  let redirect=false
  const calls:string[]=[]
  const site=Bun.serve({hostname:'127.0.0.1',port:0,tls:{cert:Bun.file(cert),key:Bun.file(key)},fetch(req){
    const path=new URL(req.url).pathname
    calls.push(path)
    if(path==='/api/health')return Response.json({profile:'zweb.wallet/1'})
    if(path==='/api/ready')return Response.json({ready:true})
    if(redirect&&path==='/workspace/')return Response.redirect(new URL('/redirected',req.url).href)
    return new Response('<title>Zweb</title>',{headers:{'Content-Type':'text/html'}})
  }})
  try{
    const origin='https://localhost:'+site.port
    // An invalid local PORT ensures remote startup never touches local services.
    const remote={ZWEB_DESKTOP_ORIGIN:origin,PORT:'invalid'}
    assert.notEqual((await check(remote)).status,0,'Untrusted server certificate was accepted')
    assert.deepEqual(calls,[])
    const trusted={...remote,NODE_EXTRA_CA_CERTS:cert}
    const result=await check(trusted)
    assert.equal(result.status,0,result.error)
    assert.equal(result.message.trim(),'Desktop workspace is ready at '+origin)
    assert.deepEqual(calls,['/api/health','/api/ready','/workspace/'])
    calls.length=0
    redirect=true
    assert.notEqual((await check(trusted)).status,0,'Unexpected redirect accepted')
    assert.deepEqual(calls,['/api/health','/api/ready','/workspace/'])
    console.log('Packaged HTTPS launch checked on loopback with isolated trust and redirects rejected.')
  }finally{await site.stop(true)}
}
try {
  writeFileSync(join(home,'.env'),'ZWEB_DESKTOP_ORIGIN=http://localhost:1\n')
  await checkOffline()
  await checkHosted()
  const workspace=await check({},true)
  assert.equal(workspace.status,0,workspace.error)
  assert.match(workspace.message,/Desktop workspace is ready at http:\/\/localhost:\d+/)
  assert(existsSync(join(service,'realm.sqlite')),'Explicit SQLite workspace was not preserved.')
  console.log('Opt-in packaged workspace started under a disposable desktop home.')
  assert.notEqual((await check({ZWEB_DESKTOP_ORIGIN:'http://localhost:1'})).status,0)
} finally {
  rmSync(home,{recursive:true,force:true})
}
