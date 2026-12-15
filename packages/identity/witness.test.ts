import {test,expect} from 'bun:test'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {create,rotate} from './index.ts'
import {challenge,verifyReceipts} from './witness.ts'
import {init,receipt} from '../../scripts/kel-witness.ts'

const seed=()=>crypto.getRandomValues(new Uint8Array(32))
const next=seed()
const inception=create(seed(),next)
const a=rotate(inception,next,seed())
const b=rotate(inception,next,seed())
function setup(){
  const dir=mkdtempSync(join(tmpdir(),'web5-checkpoint-'))
  const paths=[1,2,3,4].map(i=>join(dir,'w'+i))
  return {dir,paths,keys:paths.map(init),close(){rmSync(dir,{recursive:true,force:true})}}
}
test('detached receipts require a fresh verifier challenge and distinct pinned witnesses',()=>{
  const {paths,keys,close}=setup()
  try{
    const request=challenge(a,keys)
    expect(()=>challenge(a,[...keys.slice(1),keys[1]])).toThrow()
    expect(()=>init(paths[0])).toThrow()
    const receipts=paths.map(path=>receipt(path,a,request))
    expect(verifyReceipts(a,request,receipts.slice(1)).status).toBe('witnessed')
    expect(()=>verifyReceipts(a,request,receipts.slice(0,2))).toThrow()
    expect(()=>verifyReceipts(a,request,receipts.map(()=>receipts[0]))).toThrow()
    expect(()=>verifyReceipts(a,challenge(a,keys),receipts)).toThrow()
    expect(()=>verifyReceipts(a,{...request,issued:Date.now()-300001},receipts)).toThrow(/Expired/)
    expect(()=>verifyReceipts(b,request,receipts)).toThrow()
    expect(()=>verifyReceipts(a,request,[...receipts.slice(0,2),{...receipts[2],sig:receipts[1].sig}])).toThrow()
    expect(()=>receipt(paths[0],inception,challenge(inception,keys))).toThrow(/Rollback/)
    expect(()=>receipt(paths[0],b,challenge(b,keys))).toThrow(/Conflicting/)
  }finally{close()}
})
test('concurrent CLI processes commit only one branch and keep the prefix after reopening',async()=>{
  const {dir,paths,keys,close}=setup()
  try{
    receipt(paths[0],inception,challenge(inception,keys))
    const script=join(import.meta.dir,'../../scripts/kel-witness.ts')
    const results=await Promise.all([a,b].map(async(bundle,i)=>{
      const input=join(dir,'log'+i),request=join(dir,'request'+i)
      writeFileSync(input,JSON.stringify(bundle))
      writeFileSync(request,JSON.stringify(challenge(bundle,keys)))
      const proc=Bun.spawn([process.execPath,script,'receipt',paths[0],input,request],{stdout:'pipe',stderr:'pipe'})
      return {exit:await proc.exited,error:await new Response(proc.stderr).text(),bundle}
    }))
    expect(results.map(r=>r.exit).sort()).toEqual([0,1])
    expect(results.find(r=>r.exit)?.error).toContain('Conflicting')
    const winner=results.find(r=>!r.exit)!.bundle
    expect(receipt(paths[0],winner,challenge(winner,keys)).witness).toBe(keys[0])
  }finally{close()}
})
