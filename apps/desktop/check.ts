// Exercise the compiled launcher, outside the project, with no real wallet.
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {strict as assert} from 'node:assert'

const home=mkdtempSync(join(tmpdir(),'web5-desktop-'))
const cmd=join(import.meta.dir,'dist/Zweb.app/Contents/MacOS/Zweb')
async function check(extra:Record<string,string>={}){
  const run=Bun.spawn([cmd,'--check'],{
    cwd:home,
    env:{HOME:home,PATH:'/usr/bin:/bin:/usr/sbin:/sbin',PORT:'0',TMPDIR:home,...extra},
    stderr:'pipe',stdout:'pipe'
  })
  const [status,message,error]=await Promise.all([run.exited,new Response(run.stdout).text(),new Response(run.stderr).text()])
  return {status,message,error}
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
    if(redirect&&path==='/')return Response.redirect(new URL('/redirected',req.url).href)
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
    assert.equal(result.message.trim(),'Desktop console is ready at '+origin)
    assert.deepEqual(calls,['/api/health','/api/ready','/'])
    calls.length=0
    redirect=true
    assert.notEqual((await check(trusted)).status,0,'Unexpected redirect accepted')
    assert.deepEqual(calls,['/api/health','/api/ready','/'])
    console.log('Packaged HTTPS launch checked on loopback with isolated trust and redirects rejected.')
  }finally{await site.stop(true)}
}
try {
  writeFileSync(join(home,'.env'),'ZWEB_DESKTOP_ORIGIN=http://localhost:1\n')
  const {status,message,error}=await check()
  assert.equal(status,0,error)
  assert.match(message,/Desktop console is ready at http:\/\/localhost:\d+/)
  console.log('Packaged Rust services and console started under a disposable desktop home.')
  assert.notEqual((await check({ZWEB_DESKTOP_ORIGIN:'http://localhost:1'})).status,0)
  await checkHosted()
} finally {
  rmSync(home,{recursive:true,force:true})
}
