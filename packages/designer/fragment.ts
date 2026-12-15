// Small proof kernel for a deliberately limited, extra execution gate. No
// package code, prover plugins, logical axioms or dynamic expressions run here.
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
import {runtime} from './runtime.ts'
import {project} from '../cases/index.ts'

export type Trust={pins:string[],revoked:string[]}
export type Step={id:string,kind:string,role:string,requires:string[],independentOf:string[],evidence:string[],effect?:string}
export type Scope={profile:string,runtime:string,statements:string[]}
export type FragmentRequest={
  profile:string,level:string,scope?:Scope,hashes:{runtime:string},
  subject:{compiler:string,semantics:string,source:string,ir:string},
  definition:{profile:string,object:string,objective:string,actions:Step[]},
  ir:{profile:string,object:string,steps:Step[]}
}
type Induction={rule:string,initial:keyof typeof transitions,post:string[],operations:('pin'|'revoke'|'other')[]}
const profile='web5.positive-guards/1'
const statements=['positive-dependencies','topology','permanent-checker-revocation']
function demand(condition:unknown,message:string):asserts condition{if(!condition)throw Error('Formal fragment: '+message)}
function canonical(v:unknown):unknown{
  if(Array.isArray(v))return v.map(canonical)
  if(!v||typeof v!=='object')return v
  return Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,x])=>[k,canonical(x)]))
}
const encode=(v:unknown)=>JSON.stringify(canonical(v))
const hash=(v:unknown)=>'sha256:'+bytesToHex(sha256(new TextEncoder().encode(encode(v))))
const same=(a:unknown,b:unknown)=>encode(a)===encode(b)
const slot=(i:number)=>1n<<BigInt(i)
const valid=(id:unknown)=>typeof id==='string' && /^[a-z][a-z0-9-]{0,62}$/.test(id) && !['constructor','prototype'].includes(id)

// Each checker key has a disjoint three-state automaton. Null means refusal,
// and every command on a different key leaves the projected state untouched.
const transitions=Object.freeze({
  fresh:Object.freeze({pin:'active',revoke:null,other:'fresh'}),
  active:Object.freeze({pin:null,revoke:'revoked',other:'active'}),
  revoked:Object.freeze({pin:null,revoke:null,other:'revoked'})
})
function status(policy:Trust,id:string){
  // Even malformed double membership can never make a revoked key active.
  return policy.revoked.includes(id)?'revoked':policy.pins.includes(id)?'active':'fresh'
}
export function trustTransition(policy:Trust,op:'pin'|'revoke',id:string){
  demand(['pin','revoke'].includes(op)&&/^sha256:[a-f0-9]{64}$/.test(id),'invalid trust transition')
  const next=transitions[status(policy,id)][op]
  demand(next,'trust operation denied')
  if(next==='revoked'){
    policy.pins=policy.pins.filter(key=>key!==id)
    policy.revoked.push(id)
  }else policy.pins.push(id)
  demand(status(policy,id)===next,'inconsistent checker projection')
}

// Instruction zero reads the live trust bit. Remaining instructions read
// predecessor facts and prior gate results. Every operation is monotone over
// input-bit inclusion. Only this interpreter executes checked bytecode.
function execute(program:number[][],mask:bigint){
  const passed:boolean[]=[]
  for(const [i,code] of program.entries()){
    let pass=true
    for(const op of code){
      demand(Number.isSafeInteger(op)&&op>=0&&op<=i,'nonmonotone or forward instruction')
      if(op===0)pass=pass&&Boolean(mask&1n)
      else pass=pass&&Boolean(mask&slot(op))&&passed[op-1]
    }
    passed.push(pass)
  }
  return passed
}
function lower(steps:Step[]){
  const index=new Map(steps.map((s,i)=>[s.id,i+1]))
  return steps.map(s=>[0,...s.requires.map(id=>index.get(id)??-1)])
}

function receiver(request:FragmentRequest,target:string){
  const {definition,ir,subject,hashes,scope}=request
  demand(request.profile==='web5.check/1'&&request.level==='formal'&&
    same(scope,{profile,runtime:target,statements}),'unsupported theorem scope')
  demand(hashes.runtime===target&&subject.compiler===target&&subject.semantics===target&&
    subject.source===hash(definition)&&subject.ir===hash(ir),'runtime or source mismatch')
  demand(definition.profile==='process/1'&&valid(definition.object)&&definition.object!=='process-change'&&
    ir.profile==='process-ir/1-compact'&&ir.object===definition.object,'unsupported target family')
  const steps=ir.steps
  demand(Array.isArray(steps)&&steps.length>=1&&steps.length<=48&&definition.actions.length===steps.length,'invalid size')
  const source=new Map(definition.actions.map(a=>[a.id,a]))
  const rank=new Map(steps.map((s,i)=>[s.id,i]))
  demand(source.size===steps.length&&rank.size===steps.length,'duplicate label')
  // Compute the specification independently by recursive source traversal.
  const needed=new Map<string,bigint>()
  function visit(id:string):bigint{
    const cached=needed.get(id);if(cached!==undefined)return cached
    const s=source.get(id)
    demand(valid(id)&&s&&rank.has(id)&&s.kind==='person'&&!Object.hasOwn(s,'effect')&&
      Array.isArray(s.requires)&&s.requires.length<=48,'only human, effect-free DAGs supported')
    let mask=1n
    for(const parent of s.requires){
      demand(rank.has(parent)&&rank.get(parent)!<rank.get(id)!,'dependency order violation')
      mask|=slot(rank.get(parent)!+1)|visit(parent)
    }
    needed.set(id,mask)
    return mask
  }
  const requirements=steps.map(step=>{
    demand(step.kind==='person'&&!Object.hasOwn(step,'effect')&&step.requires.length<=48,'unsupported instruction')
    return visit(step.id)
  })
  const program=lower(steps)
  const theorem=hash([scope,subject,hashes,requirements.map(String),transitions])
  return {program,requirements,theorem}
}

// Over a monotone Boolean function, accepting the least sufficient valuation
// and rejecting every maximal insufficient valuation proves equality for all
// valuations. The kernel derives those boundaries from the receiver's graph.
function boundaries(program:number[][],masks:bigint[]){
  const top=slot(program.length+1)-1n
  const negative=Array.from({length:program.length+1},(_,i)=>execute(program,top^slot(i)))
  return masks.map((mask,i)=>{
    demand(execute(program,mask)[i]===true,'missing constructive gate witness')
    const absent=[]
    for(let bit=0;bit<=program.length;bit++){
      if(!(mask&slot(bit)))continue
      demand(negative[bit][i]===false,'gate accepts without a required fact')
      absent.push(bit)
    }
    return {rule:'monotone-sandwich',rank:i,minimum:String(mask),absent}
  })
}
function checkInduction(cert:Induction){
  demand(same(cert,{rule:'inductive-invariant',initial:'fresh',post:['revoked'],operations:['pin','revoke','other']}),
    'unsupported induction schema')
  // Every successful revoke establishes I. All permitted next transitions
  // preserve I. Rejection is stuttering. Other keys cannot change this key.
  for(const [state,row] of Object.entries(transitions)){
    for(const op of cert.operations){
      const next=row[op]??state
      if(cert.post.includes(state)||op==='revoke'&&row[op]!==null)
        demand(cert.post.includes(next)&&next!=='active','revocation invariant violated')
    }
  }
  demand(transitions[cert.initial].pin==='active'&&transitions.active.revoke==='revoked','vacuous trust theorem')
}
function envelope(request:FragmentRequest,target:string){
  const {program,requirements,theorem}=receiver(request,target)
  return {profile,kernel:'web5.guard-vm/1',statement:theorem,refinement:hash([theorem,target,program]),
    target,axioms:[] as string[],program,translation:boundaries(program,requirements),
    induction:{rule:'inductive-invariant',initial:'fresh',post:['revoked'],operations:['pin','revoke','other']} as Induction}
}
export function proveFragment(request:FragmentRequest){return envelope(request,runtime)}
export function checkProof(request:FragmentRequest,proof:unknown,target:string=runtime){
  demand(same(proof,envelope(request,target)),'statement, axioms, runtime or translation mismatch')
  checkInduction((proof as ReturnType<typeof envelope>).induction)
  return true
}
export function enforceFragment(request:FragmentRequest,proof:unknown,{item,cmd,policy,pin,now}:{item?:{definition:unknown}|null,cmd:{type:string,action?:unknown},policy:Trust,pin:string,now:string}){
  checkProof(request,proof,request.hashes.runtime)
  demand(status(policy,pin)==='active','checker authority revoked')
  if(cmd.type!=='case.act')return
  demand(item&&hash(item.definition)===request.subject.source,'case is not pinned to this proof')
  const facts=project(item as Parameters<typeof project>[0],now).facts
  const steps=request.ir.steps
  const i=steps.findIndex(s=>s.id===cmd.action)
  const mask=steps.reduce((bits,s,index)=>Object.hasOwn(facts,s.id)?bits|slot(index+1):bits,1n)
  demand(i>=0&&execute((proof as ReturnType<typeof envelope>).program,mask)[i]===true,'missing live dependency')
}
