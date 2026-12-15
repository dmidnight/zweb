import {generateKeyPairSync} from 'node:crypto'
import {readFileSync,statSync,writeFileSync} from 'node:fs'
import type {CheckRequest} from '../../packages/designer/assurance.ts'
import {fileURLToPath} from 'node:url'
import {isDeepStrictEqual as equal} from 'node:util'
import {hash,keypair} from '../../packages/kernel/index.ts'
import * as compiler from '../../packages/designer/index.ts'
import * as cases from '../../packages/cases/index.ts'
import {proveFragment,checkProof} from '../../packages/designer/fragment.ts'
import {runtime} from '../../packages/designer/runtime.ts'
import {explore} from './assurance-model.ts'

type SolverResult={status:number,stdout?:string,stderr?:string,error?:Error}
type Options={bound?:number,timeout?:number,solver?:(input:string,timeout:number)=>SolverResult}
type Body={
  request:string,result:string,premises:string,witnesses:string[],
  proof?:ReturnType<typeof proveFragment>,model?:ReturnType<typeof explore>,
  solver:ReturnType<typeof solve>&{translation:ReturnType<typeof checkTranslation>,corrections?:string[]},
  exploration?:{bound:number,covered:string[],counterexamples:string[],unexplored:string[],fairness:string}
}
function runZ3(input:string,timeout:number):SolverResult{
  const result=Bun.spawnSync(['z3','-in','-smt2'],{
    stdin:new TextEncoder().encode(input),stdout:'pipe',stderr:'pipe',
    timeout:timeout+500,maxBuffer:32768,env:{PATH:process.env.PATH}
  })
  return {status:result.exitCode,stdout:result.stdout.toString(),stderr:result.stderr.toString()}
}
function demand(ok:unknown,reason:string):asserts ok{if(!ok)throw Error(reason)}
const digest=(s:unknown)=>typeof s==='string'&&/^sha256:[0-9a-f]{64}$/.test(s)

// Translation certificate for the compact decision fragment only. A guard
// consists solely of positive atomic predicates under conjunction. A sorted,
// duplicate-free set of atoms is its unique normal form on arbitrary Boolean
// valuations. Compare by action ID and also check each dependency precedes use.
export function checkTranslation(definition:CheckRequest['definition'],ir:CheckRequest['ir']) {
  demand(ir.profile==='process-ir/1-compact' && definition.object===ir.object,'Unexpected executable fragment')
  const byId=new Map(definition.actions.map(a=>[a.id,a]))
  demand(byId.size===definition.actions.length && ir.steps.length===byId.size,'Action cardinality mismatch')
  const seen=new Set(), proof=[]
  for(const op of ir.steps){
    const rule=byId.get(op.id)
    demand(rule && !seen.has(op.id) && op.requires.every(x=>seen.has(x)),'Missing or non-topological step')
    const src=[['actor',rule.kind],['role',rule.role]]
    for(const source of rule.requires)src.push(['current',source])
    for(const source of rule.independentOf)src.push(['separate',source])
    for(const value of rule.evidence)src.push(['evidence',value])
    const executable=[['role',op.role],['actor',op.kind],...op.evidence.map(k=>['evidence',k]),
      ...op.independentOf.map(k=>['separate',k]),...op.requires.map(k=>['current',k])]
    demand(equal(src.sort(),executable.sort()) && rule.effect===op.effect,'Translation differs at '+op.id)
    proof.push([op.id,hash(src),op.effect??null])
    seen.add(op.id)
  }
  return {kernel:'compact-guard-normalization/1',scope:'Conjunctions of typed guard atoms and effect labels only',proof}
}

// No expression or identifier from the input enters the solver stream.
// Construct integer variables solely from indices of bounded arrays.
export function solve(steps:CheckRequest['ir']['steps'],actors:CheckRequest['actors'],trace:CheckRequest['trace'],{timeout=5000,solver=runZ3}:Options={}){
  demand(Number.isInteger(timeout)&&timeout>=1&&timeout<=30000,'Bad timeout bound')
  demand(steps.length>0&&steps.length<=48&&Array.isArray(actors)&&actors.length>0&&actors.length<=256,'Invalid roster or action count')
  demand(new Set(actors.map(a=>a.id)).size===actors.length && actors.every(a=>
    typeof a.id==='string' && a.id && typeof a.controller==='string' && a.controller && Array.isArray(a.roles)),'Ambiguous actor')
  demand(trace.length===steps.length,'Missing positive trace')
  const controls=[...new Set(actors.map(a=>a.controller))]
  const index=new Map(steps.map((s,i)=>[s.id,i]))
  const lines=['(set-logic QF_LIA)','(set-option :timeout '+timeout+')']
  const witness=[]
  for(const [i,s] of steps.entries()){
    const actor=actors.find(a=>a.id===trace[i].actor)
    demand(trace[i].action===s.id && actor && actor.kind===s.kind && actor.roles.includes(s.role),'Missing positive witness for '+s.id)
    const permitted=actors.filter(a=>a.kind===s.kind && a.roles.includes(s.role)).map(a=>controls.indexOf(a.controller))
    lines.push('(declare-const v'+i+' Int)','(assert (or '+permitted.map(n=>'(= v'+i+' '+n+')').join(' ')+'))')
    for(const prev of s.independentOf){
      demand((index.get(prev)??i)<i,'Missing prior controller')
      lines.push('(assert (distinct v'+i+' v'+index.get(prev)+'))')
    }
    witness.push('(assert (= v'+i+' '+controls.indexOf(actor.controller)+'))')
  }
  lines.push('(check-sat)',...witness,'(check-sat)','(exit)')
  const input=lines.join('\n')+'\n'
  const result=solver(input,timeout)
  demand(!result.error && result.status===0 && !result.stderr,'Solver failed, unavailable or timed out')
  const answers=(result.stdout??'').trim().split(/\s+/)
  demand(answers.length===2 && answers[0]==='sat',answers[0]==='unsat'?'Unsatisfiable controller premises':'Solver returned unknown or malformed results')
  demand(answers[1]==='sat','Missing or invalid positive witness')
  return {tool:'Z3',logic:'QF_LIA',timeoutMs:timeout,input:hash(input),answers,
    scope:'Role eligibility, actor kind and independent controller assignment for each compiled action'}
}
// Replay every possible single correction on a fully accepted copy. Compare
// the actual supported facts with the dependency closures of the finite model.
function corrections(target:compiler.Definition,actors:CheckRequest['actors'],trace:CheckRequest['trace'],slices:ReturnType<typeof explore>['actionSlices']){
  const baseline=cases.initial(),caseId='receiver'
  const ctx={actors,definitions:[target],hash,now:'2026-01-01T12:00:00.000Z'}
  cases.apply(baseline,{type:'case.open',title:'Receiver verification',caseId,process:target.object},
    {...ctx,actor:actors.find(a=>a.kind==='person'),id:'receiver-open'})
  function commit(state:cases.CaseState,i:number,prefix:string){
    const t=trace[i],actor=actors.find(a=>a.id===t.actor)
    cases.apply(state,{type:'case.act',action:t.action,caseId,revision:state.items[0].revision,
      evidence:prefix+' '+t.action,outcome:'accept'},{...ctx,actor,id:prefix+'-'+i})
  }
  for(const i of trace.keys())commit(baseline,i,'baseline')
  return slices.map(({correction,invalidated},i)=>{
    const trial=structuredClone(baseline)
    commit(trial,i,'corrected')
    for(const [action,event] of Object.entries(baseline.items[0].facts)){
      const now=trial.items[0].facts[action]
      demand(invalidated.includes(action)?action===correction?now?.id==='corrected-'+i:!now:now?.id===event.id,
        'Runtime invalidation differs for '+correction+' → '+action)
    }
    return hash(trial.items[0].facts)
  })
}

export function check(input:CheckRequest,options:Options={}){
  const {profile,definition,ir,subject,trace,actors,hashes,level}=input
  demand(profile==='web5.check/1' && ['enhanced','high','formal'].includes(level),'Unsupported check profile')
  demand(hashes.runtime===runtime && digest(hashes.decision)&&digest(hashes.trust),'Unrecognized runtime or policy digest')
  demand(subject.compiler===runtime && subject.semantics===runtime && subject.assumptions===hash([actors,'isolated vectors without live effects']),'Runtime or roster binding mismatch')
  const target=compiler.compile(definition)
  demand(subject.source===hash(definition)&&subject.ir===hash(ir)&&subject.target===hash(target),'Substituted source, IR or executable')
  demand(equal(ir,{profile:'process-ir/1-compact',object:definition.object,steps:target.actions}),'Executable regeneration failed')
  const translation=checkTranslation(definition,ir)
  const solver=solve(ir.steps,actors,trace,options)
  demand(equal(compiler.run(definition,{actors,hash}),trace),'Candidate trace diverged from local execution')
  const body:Body={request:hash(input),result:'pass',premises:'sat',witnesses:ir.steps.map(a=>a.id),solver:{...solver,translation}}
  if(level!=='enhanced'){
    const model=explore(ir.steps,options.bound??8)
    body.model=model
    body.solver.corrections=corrections(target,actors,trace,model.actionSlices)
    body.exploration={bound:model.bound,covered:['concurrent','correction','failure','recovery'],counterexamples:[],unexplored:[],
      fairness:'All modeled schedules through bound. Progress requires restored connectivity and fair reconciliation. No unbounded liveness result.'}
  }
  if(level==='formal'){
    body.proof=proveFragment(input)
    checkProof(input,body.proof)
  }
  return body
}

export function signCheck(input:CheckRequest,key:ReturnType<typeof keypair>,options:Options={}){
  const body=check(input,options)
  return {body,publicKey:key.publicKey,signature:key.sign(body)}
}
function readJSON<T>(path:string,max:number):T{
  const info=statSync(path)
  demand(info.isFile()&&info.size<=max,'Invalid or oversized input file')
  return JSON.parse(readFileSync(path,'utf8'))
}
function main([request,keyFile,bound,...rest]:string[]){
  demand(request&&keyFile&&!rest.length,'Usage: bun apps/verifier/assurance.ts request.json checker-private.jwk [depth]')
  if(request==='--init' && bound===undefined){
    const {privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
    const jwk=privateKey.export({format:'jwk'})
    writeFileSync(keyFile,JSON.stringify(jwk),{flag:'wx',mode:0o600})
    const {publicKey}=keypair(jwk)
    console.log(JSON.stringify({publicKey,fingerprint:hash(publicKey)}))
    return
  }
  const probe=Bun.spawnSync([process.execPath,fileURLToPath(new URL('../../scripts/fingerprint.ts',import.meta.url)),'--check'],{timeout:10000})
  demand(probe.exitCode===0,'Runtime fingerprint is stale or unavailable')
  demand((statSync(keyFile).mode & 0o077)===0,'Protect checker key with file mode 0600')
  const jwk=readJSON<JsonWebKey>(keyFile,4096)
  demand(jwk.kty==='EC'&&jwk.crv==='P-256'&&typeof jwk.d==='string'&&jwk.d.length===43,'Expected a P-256 private JWK')
  const result=signCheck(readJSON(request,2*1024*1024),keypair(jwk),{bound:bound===undefined?8:Number(bound)})
  console.log(JSON.stringify(result))
}
if(import.meta.main){
  try{main(process.argv.slice(2))}catch(e){console.error(e instanceof Error?e.message:String(e));process.exitCode=1}
}
