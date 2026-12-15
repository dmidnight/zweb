import {expect,test} from 'bun:test'
import {execFileSync} from 'node:child_process'
import {mkdtemp,rm,writeFile,chmod} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {definition,keygen,perform} from './factory-operator.ts'
import {hash} from './decisive-client.ts'

test('independent factory keys, scoped assignments and receipt-bound handoffs',async()=>{
  const root=await mkdtemp(join(tmpdir(),'factory-operator-'))
  const file=(name:string)=>join(root,name)
  const save=async(name:string,value:unknown)=>writeFile(file(name),JSON.stringify(value),{mode:0o600})
  const commit=execFileSync('git',['rev-parse','HEAD'],{cwd:import.meta.dir,encoding:'utf8'}).trim()
  try{
    expect((await definition(commit)).actions.some(a=>a.effect)).toBe(false)
    const keys={implement:await keygen('implement',file('one')),test:await keygen('test',file('two')),review:await keygen('review',file('three'))}
    await expect(keygen('implement',file('one'))).rejects.toThrow()
    const policy={origin:'http://localhost:4180',realm:'realm',caseId:'case',commit,keys}
    const job={head:hash('head'),revision:1}
    await save('scope',{...policy,stage:'implement'})
    await save('job',job)
    const work=(key:string,out:string)=>perform(file(key),file('scope'),file('job'),file(out))
    await expect(work('two','wrong-role')).rejects.toThrow()
    const a=await work('one','build')
    const output=await Bun.file(file('build/response.json')).json()
    expect(Object.keys(output).sort()).toEqual(['manifest','outgoing','request'])
    expect(output.request).toEqual(a.request)
    expect(output.manifest).toEqual(a.manifest)
    const evidence=JSON.parse((a.request as unknown as {cmd:{evidence:string}}).cmd.evidence)
    for(const [stage,key] of [['test','two'],['review','three']]){
      const prior=await Bun.file(file('build/'+stage+'.json')).json()
      const next={...job,revision:2,prior,expectedHandoff:evidence.handoffs[stage]}
      await save('scope',{...policy,stage})
      await save('job',{...next,commit:'0'.repeat(40)})
      await expect(work(key,'extra')).rejects.toThrow()
      await save('job',{...next,expectedHandoff:hash('bad')})
      await expect(work(key,'substituted')).rejects.toThrow()
      await save('job',next)
      const b=await work(key,stage)
      expect(a.manifest).toEqual(b.manifest)
      expect(b.request.proof.userId).not.toBe(a.request.proof.userId)
      await save('scope',{...policy,stage,caseId:'altered'})
      await expect(work(key,'replay-'+stage)).rejects.toThrow()
    }
    await chmod(file('three'),0o644)
    await expect(work('three','bad-mode')).rejects.toThrow()
  }finally{await rm(root,{recursive:true,force:true})}
})
