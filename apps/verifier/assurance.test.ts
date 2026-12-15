import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtempSync,readFileSync,rmSync,statSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import type {Trust} from '../../packages/designer/fragment.ts'
import {hash,keypair} from '../../packages/kernel/index.ts'
import {actors} from '../../packages/kernel/actors.ts'
import {runtime} from '../../packages/designer/runtime.ts'
import {compile,run} from '../../packages/designer/index.ts'
import {checkProof,proveFragment,enforceFragment,trustTransition} from '../../packages/designer/fragment.ts'
import {assure,formalScope} from '../../packages/designer/assurance.ts'
import example from '../../examples/permit.json' with {type:'json'}
import {check,solve,signCheck,checkTranslation} from './assurance.ts'
import {receive} from './assurance-receive.ts'
import {explore} from './assurance-model.ts'

test('checker initialization stores a private ML-DSA seed and publishes only the matching public key',()=>{
  const cwd=mkdtempSync(join(tmpdir(),'zweb-checker-'))
  try{
    const file=join(cwd,'checker.jwk')
    const init=()=>Bun.spawnSync([process.execPath,join(import.meta.dir,'assurance.ts'),'--init',file],{cwd})
    const created=init()
    assert.equal(created.exitCode,0,created.stderr.toString())
    assert.equal(statSync(file).mode&0o077,0)
    const jwk=JSON.parse(readFileSync(file,'utf8'))
    const {publicKey}=keypair(jwk)
    assert.equal(publicKey.alg,'ML-DSA-65')
    assert.deepEqual(JSON.parse(created.stdout.toString()),{publicKey,fingerprint:hash(publicKey)})
    assert.notEqual(init().exitCode,0)
    assert.deepEqual(JSON.parse(readFileSync(file,'utf8')),jwk)
  }finally{rmSync(cwd,{recursive:true,force:true})}
})

function packet(level='high',permit=example){
  const target=compile(permit)
  const ir={profile:'process-ir/1-compact',object:target.object,steps:target.actions}
  const report={manifest:{subject:{source:hash(permit),ir:hash(ir),target:hash(target),policy:hash([])},obligations:[]},
    bundle:{trace:run(permit,{actors,hash}),changes:[]},ir}
  const d={level,definition:permit,head:hash(permit),authors:['operator']}
  const key=keypair()
  const ctx={actors,hash,assurance:{version:1,revoked:[],pins:[hash(key.publicKey)],floor:'standard',scope:formalScope()}}
  const {request}=assure(report,d,{...ctx,previewAssurance:true})
  return {request,accept:(check:unknown)=>assure(report,{...d,checks:[check]},ctx),key}
}
const z3=Boolean(Bun.which('z3'))
test.skipIf(!z3)('receiver checks actual candidate assignment and graph, rejects stronger claims',()=>{
  for(const level of ['enhanced','high']){
    const {request,accept,key}=packet(level)
    const result=signCheck(request,key)
    assert.equal(accept(result).manifest.level,level)
    const mutated=structuredClone(request)
    mutated.ir.steps.at(-1)!.effect='send'
    assert.throws(()=>checkTranslation(mutated.definition,mutated.ir),/differs/)
    assert.throws(()=>check(mutated),/Substituted/)
    request.trace[0].denied=[]
    assert.throws(()=>check(request),/diverged/)
  }
  assert.throws(()=>check(packet('formal').request),/formal|effect|human/i)
})
test('solver rejects contradictions, timeouts, unknown, and vacuous witnesses',()=>{
  const {request:r}=packet()
  const check=(result:{stdout?:string,error?:Error})=>solve(r.ir.steps,r.actors,r.trace,{solver:()=>({status:0,...result})})
  assert.throws(()=>check({stdout:'unknown\nsat'}),/unknown/)
  assert.throws(()=>check({error:Error('timeout')}),/timed out/)
  assert.throws(()=>check({stdout:'sat\nunsat'}),/witness/)
  assert.throws(()=>solve(r.ir.steps,r.actors,[]),/positive trace/)
  if(z3)assert.throws(()=>solve(r.ir.steps,r.actors.map(a=>({...a,controller:'only'})),r.trace),/Unsatisfiable/)
})
test('finite exploration detects duplicate receiver and old-grant counterexamples',()=>{
  const {request:r}=packet()
  const m=explore(r.ir.steps,8)
  assert.ok(m.states>100&&m.transitions>m.states)
  assert.deepEqual(m.actionSlices.find(a=>a.correction==='submit')!.invalidated,['submit','inspect','decide'])
  assert.throws(()=>explore(r.ir.steps,3),/Depth/)
  assert.throws(()=>explore(r.ir.steps,4,{mutant:'no-epoch'}),(e:unknown)=>e instanceof Error&&'counterexample' in e&&Array.isArray(e.counterexample)&&e.counterexample.includes('commit-a'))
  assert.throws(()=>explore(r.ir.steps,4,{mutant:'no-dedup'}),(e:unknown)=>e instanceof Error&&'counterexample' in e&&Array.isArray(e.counterexample)&&e.counterexample.includes('commit-a'))
})

function fragment(){
  const definition=structuredClone(example)
  definition.actions=definition.actions.filter(a=>a.id!=='pay')
  const last=definition.actions.at(-1)!
  delete last.effect
  last.requires=['inspect']
  return packet('formal',definition)
}
test.skipIf(!z3)('formal receiver authorizes only scoped proof checked on local deployed code',()=>{
  const {request,key,accept}=fragment()
  const report=signCheck(request,key)
  assert.equal(accept(report).manifest.level,'formal')
  assert.equal(receive(request,report,hash(key.publicKey)).verified,request.scope!.profile)
  assert.throws(()=>receive(request,{...report,signature:report.signature+'='},hash(key.publicKey)),/signature/)
  assert.throws(()=>receive(request,{...report,signature:keypair().sign(report.body)},hash(key.publicKey)),/signature/)
  assert.throws(()=>receive(request,report,hash('other signer')),/Untrusted/)
  type Attack={statement:string,axioms:string[],target:string,translation?:{absent:number[]}[],program:number[][],induction:{operations:string[]}}
  const attacks:((proof:Attack)=>void)[]=[p=>p.statement=hash('weaker'),p=>p.axioms.push('admit'),
    p=>p.target=hash('different runtime'),p=>delete p.translation,
    p=>p.program[1].pop(),p=>p.induction.operations.pop(),p=>p.translation![1].absent=[]]
  for(const mutate of attacks){
    const body=structuredClone(report.body)
    assert.ok(body.proof)
    mutate(body.proof)
    const resigned={body,publicKey:key.publicKey,signature:key.sign(body)}
    assert.throws(()=>receive(request,resigned,hash(key.publicKey)))
    assert.throws(()=>accept(resigned))
  }
})
test('proof VM gates all transitive dependencies and rejects checker resurrection',()=>{
  const {request}=fragment()
  const proof=proveFragment(request)
  const pin=hash('checker'),policy:Trust={pins:[],revoked:[]}
  trustTransition(policy,'pin',pin)
  const args={cmd:{type:'case.act',action:'decide'},item:{definition:request.definition,
    effects:[],facts:{} as Record<string,{id:string,support:string[]}>,history:[]},policy,pin,now:'2026-12-12T00:00:00.000Z'}
  for(const i of [0,1,2,3]){
    args.item.facts={}
    const facts=args.item.facts
    if(i&1)facts.submit={id:'a',support:[]}
    if(i&2)facts.inspect={id:'b',support:['a']}
    const act=()=>enforceFragment(request,proof,args)
    if(i===3)assert.doesNotThrow(act)
    else assert.throws(act,/missing live dependency/)
  }
  trustTransition(policy,'revoke',pin)
  assert.throws(()=>trustTransition(policy,'pin',pin))
  assert.throws(()=>enforceFragment(request,proof,args),/revoked/)
  const changed=structuredClone(request)
  changed.scope!.statements.pop()
  assert.throws(()=>checkProof(changed,proof),/scope/)
  const bad=structuredClone(request)
  bad.ir.steps.at(-1)!.requires=[]
  bad.subject.ir=hash(bad.ir)
  assert.throws(()=>proveFragment(bad),/required fact/)
})
