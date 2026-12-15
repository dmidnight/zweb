import {test,expect} from 'bun:test'
import {join} from 'node:path'
import {mkdtempSync,writeFileSync,readFileSync,rmSync,statSync,chmodSync,symlinkSync,linkSync,unlinkSync} from 'node:fs'
import {tmpdir} from 'node:os'

test('offline creation, presentation, recovery, pin checks and protected outputs',()=>{
  const cwd=mkdtempSync(join(tmpdir(),'zweb-solo-'))
  const secrets:string[]=[]
  function run(args:string[],ok=true,input=''){
    const p=Bun.spawnSync([process.execPath,join(import.meta.dir,'kel.ts'),...args],
      {cwd,stdin:Buffer.from(input+'\n')})
    for(const secret of secrets)expect(p.stdout.toString()+p.stderr.toString()).not.toContain(secret)
    if(ok && !p.success)throw Error(p.stderr.toString())
    expect(p.success).toBe(ok)
    if(!ok)expect(p.stdout.byteLength).toBe(0)
    return p.stdout.toString().trim()
  }
  try{
    const path=(name:string)=>join(cwd,name)
    const file=['--wrapping-key','device']
    const other=['--wrapping-key','second']
    for(const name of ['device','second']){
      expect(run(['wrapping-key',name])).toBe('')
      const value=readFileSync(path(name),'utf8')
      expect(value).toMatch(/^[A-Za-z0-9_-]{43}\n$/)
      secrets.push(value.trim())
      expect(statSync(path(name)).mode&0o777).toBe(0o600)
      run(['wrapping-key',name],false)
      expect(readFileSync(path(name),'utf8')).toBe(value)
    }
    expect(secrets[0]).not.toEqual(secrets[1])
    run(['create','v1'],false,secrets[0])
    run(['create','v1','--pass-file','device'],false)
    chmodSync(path('device'),0o644)
    run(['create','v1',...file],false)
    chmodSync(path('device'),0o600)
    symlinkSync(path('device'),path('link'))
    run(['create','v1','--wrapping-key','link'],false)
    linkSync(path('device'),path('hard-link'))
    run(['create','v1',...file],false)
    unlinkSync(path('hard-link'))
    for(const bad of ['A'.repeat(43),'B'.repeat(43),'short',secrets[0]+'=',secrets[0]+'\n\n']){
      writeFileSync(path('bad'),bad,{mode:0o600})
      run(['create','v1','--wrapping-key','bad'],false)
    }
    const initial=JSON.parse(run(['create','v1',...file]))
    expect(initial.did).toStartWith('did:zweb:solo:I')
    run(['create','v1',...file],false)
    expect(statSync(path('v1')).mode&0o777).toBe(0o700)
    for(const file of ['key','history','share-1','share-2','share-3'])
      expect(statSync(path('v1/'+file+'.json')).mode&0o777).toBe(0o600)
    const history='v1/history.json'
    const nonce=run(['nonce'])
    const audience='urn:verifier:test'
    const prove=['prove',history,'v1/key.json',audience,nonce]
    run(prove,false,secrets[0])
    run([...prove,...other],false)
    const proof=run([...prove,...file])
    const signed=JSON.parse(proof)
    expect(signed.profile).toBe('zweb.solo.challenge/1')
    expect(Buffer.from(signed.signature,'base64url')).toHaveLength(3309)
    writeFileSync(path('proof'),proof)
    const verify=['verify',history,'proof',audience,nonce,initial.head]
    expect(JSON.parse(run(verify)).verified).toBe(true)
    run(['verify',history,'proof',audience,run(['nonce'])],false)
    run(['verify',history,'proof','different',nonce],false)
    const changed=(signed.signature[0]==='A'?'B':'A')+signed.signature.slice(1)
    for(const patch of [{profile:'unknown'},{signature:changed},{signature:'A'.repeat(86)},{extra:1}]){
      writeFileSync(path('proof'),JSON.stringify({...signed,...patch}))
      run(verify,false)
    }
    writeFileSync(path('proof'),proof)
    run(['recover',history,'v1/share-1.json','v1/share-1.json','v2',...file],false)
    const next=JSON.parse(run(['recover',history,'v1/share-1.json','v1/share-3.json','v2',...other]))
    expect(next.did).toEqual(initial.did)
    expect(next.head).not.toEqual(initial.head)
    expect(JSON.parse(run(['resolve','v2/history.json',initial.head])).version).toBe(2)
    run(['resolve',history,next.head],false)
    run(['verify','v2/history.json','proof',audience,nonce],false)
    const renewed=['prove','v2/history.json','v2/key.json',audience,run(['nonce'])]
    run([...renewed,...file],false)
    expect(JSON.parse(run([...renewed,...other])).head).toBe(next.head)
    const latest=JSON.parse(run(['rotate','v2/history.json','v2/share-1.json','v2/share-2.json','v3',...other]))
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
