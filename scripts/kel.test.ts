import {test,expect} from 'bun:test'
import {join} from 'node:path'
import {mkdtempSync,writeFileSync,rmSync,statSync,chmodSync,symlinkSync} from 'node:fs'
import {tmpdir} from 'node:os'

test('offline creation, presentation, recovery, pin checks and protected outputs',()=>{
  const cwd=mkdtempSync(join(tmpdir(),'web5-kel-'))
  const pass=crypto.randomUUID()
  function run(args:string[],ok=true,input=''){
    const p=Bun.spawnSync([process.execPath,join(import.meta.dir,'kel.ts'),...args],
      {cwd,stdin:Buffer.from(input+'\n')})
    expect(p.stdout.toString()+p.stderr.toString()).not.toContain(pass)
    if(ok && !p.success)throw Error(p.stderr.toString())
    expect(p.success).toBe(ok)
    if(!ok)expect(p.stdout.byteLength).toBe(0)
    return p.stdout.toString().trim()
  }
  try{
    const path=(name:string)=>join(cwd,name)
    const file=['--pass-file','pass']
    writeFileSync(path('pass'),pass,{mode:0o644})
    chmodSync(path('pass'),0o644)
    run(['create','v1',...file],false)
    chmodSync(path('pass'),0o600)
    symlinkSync(path('pass'),path('link'))
    run(['create','v1','--pass-file','link'],false)
    const initial=JSON.parse(run(['create','v1',...file]))
    run(['create','v1',...file],false)
    expect(statSync(path('v1')).mode&0o777).toBe(0o700)
    for(const file of ['key','history','share-1','share-2','share-3'])
      expect(statSync(path('v1/'+file+'.json')).mode&0o777).toBe(0o600)
    const history='v1/history.json'
    const nonce=run(['nonce'])
    const audience='urn:verifier:test'
    const prove=['prove',history,'v1/key.json',audience,nonce]
    run(prove,false,crypto.randomUUID())
    const proof=run(prove,true,pass)
    writeFileSync(path('proof'),proof)
    const verify=['verify',history,'proof',audience,nonce,initial.head]
    expect(JSON.parse(run(verify)).verified).toBe(true)
    run(['verify',history,'proof',audience,run(['nonce'])],false)
    run(['verify',history,'proof','different',nonce],false)
    run(['recover',history,'v1/share-1.json','v1/share-1.json','v2',...file],false)
    const next=JSON.parse(run(['recover',history,'v1/share-1.json','v1/share-3.json','v2',...file]))
    expect(next.did).toEqual(initial.did)
    expect(next.head).not.toEqual(initial.head)
    expect(JSON.parse(run(['resolve','v2/history.json',initial.head])).version).toBe(2)
    run(['resolve',history,next.head],false)
    run(['verify','v2/history.json','proof',audience,nonce],false)
    const latest=JSON.parse(run(['rotate','v2/history.json','v2/share-1.json','v2/share-2.json','v3'],true,pass))
    expect(latest.version).toBe(3)
    expect(latest.did).toEqual(initial.did)
  }finally{rmSync(cwd,{recursive:true,force:true})}
},30000)

test('lookup accepts surviving mirrors and rejects competing signed histories',async()=>{
  const {create,rotate,verify}=await import('../packages/identity/index.ts')
  const seed=(i:number)=>new Uint8Array(32).fill(i)
  const initial=create(seed(1),seed(2))
  const next=rotate(initial,seed(2),seed(3))
  const fork=rotate(initial,seed(2),seed(4))
  const server=Bun.serve({hostname:'localhost',port:0,fetch(req){
    const path=new URL(req.url).pathname
    if(path==='/offline')return new Response(null,{status:503})
    return Response.json(path==='/old'?initial:path==='/fork'?fork:next)
  }})
  try{
    async function lookup(paths:string[]){
      const proc=Bun.spawn([process.execPath,join(import.meta.dir,'kel.ts'),'lookup',initial.did,verify(next).head,
        ...paths.map(p=>'http://localhost:'+server.port+'/'+p)],{stdout:'pipe',stderr:'pipe'})
      const [code,out,err]=await Promise.all([proc.exited,new Response(proc.stdout).text(),new Response(proc.stderr).text()])
      return {code,out,err}
    }
    const ok=await lookup(['old','current','offline'])
    expect(ok.code).toBe(0)
    expect(JSON.parse(ok.out)).toMatchObject({version:2,verifiedSources:2,failedSources:1,freshness:'unknown',pinMatched:true})
    expect((await lookup(['old'])).err).toContain('stale')
    expect((await lookup(['current','fork'])).err).toContain('conflicted')
  }finally{server.stop(true)}
})
