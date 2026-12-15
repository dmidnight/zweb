import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {keypair,hash} from '../kernel/index.ts'
import {apply,init,guard,assure,formalScope,type AssuranceState} from './assurance.ts'
import {compile,run} from './index.ts'
import {check} from '../../apps/verifier/assurance.ts'
import {actors} from '../kernel/actors.ts'
import permit from '../../examples/permit.json' with {type:'json'}

function fixture(level='high'){
  const key=keypair()
  const state:AssuranceState={cases:{items:[]},designer:{drafts:[],definitions:[permit],releases:[]}}
  init(state)
  const ctx={hash,actors,actor:actors.find(a=>a.roles.includes('owner'))!,assurance:state.assurance,runtime:undefined as string|undefined}
  const fingerprint=hash(key.publicKey)
  const policy=(type:string,fields:{fingerprint:string}|{floor:string}={fingerprint})=>apply(state,{type:'assurance.'+type,version:state.assurance.version,...fields},ctx)
  policy('pin')
  const target=compile(permit)
  const ir={profile:'process-ir/1-compact',object:target.object,steps:target.actions}
  const report={manifest:{subject:{source:hash(permit),ir:hash(ir),target:hash(target),policy:hash([])},obligations:[]},
    bundle:{trace:run(permit,{actors,hash}),changes:[]},ir}
  const d={id:'draft',level,definition:permit,head:hash(permit),authors:['owner']}
  const {request}=assure(report,d,{...ctx,previewAssurance:true})
  // The boundary exercised here is a trusted checker signing arbitrary reports.
  // Separate CLI integration tests require Z3 and exercise the actual solver.
  const body=check(request,{solver:()=>({status:0,stdout:'sat\nsat'})})
  const sign=(body:object)=>({body,publicKey:key.publicKey,signature:key.sign(body)})
  const accept=(result=sign(body))=>assure(report,{...d,checks:[result]},ctx)
  return {request,policy,state,ctx,body,sign,d,accept}
}

test('A28–A30 receiver checks signature, source, solver, witnesses, concurrent paths and model',()=>{
  const {sign,body,accept,ctx}=fixture()
  assert.equal(accept().manifest.level,'high')
  assert.throws(()=>accept({...sign(body),signature:'bad'}),/untrusted/)
  for(const [patch,reason] of [
    [{request:hash('substituted')},/different request/],
    [{result:'unknown'},/inconclusive/],
    [{premises:'unsat'},/premises/],
    [{witnesses:[]},/witness/],
    [{solver:{...body.solver,answers:['sat','unknown']}},/solver/],
    [{exploration:{...body.exploration,covered:['concurrent']}},/interleavings/],
    [{model:{...body.model,transitions:1}},/local model/]
  ] as const)assert.throws(()=>accept(sign({...body,...patch})),reason)
  ctx.runtime=hash('new interpreter')
  assert.throws(()=>accept(),/different request/)
})

test('A32 local receiver revocation stops releases, preserves evidence and permits recording a prior receipt',()=>{
  const {state,d,accept,policy,ctx}=fixture()
  const report=accept()
  const digest=hash(report)
  state.designer.drafts.push({...d,stage:'active',report})
  state.designer.releases.push({draftId:d.id,process:permit.object})
  state.cases.items.push({id:'permit-1',definition:permit})
  const cmd={type:'dispatch.release',caseId:'permit-1'}
  guard(state,cmd,ctx)
  policy('revoke')
  assert.equal(hash(report),digest)
  assert.throws(()=>guard(state,cmd,ctx),/suspended/)
  assert.throws(()=>policy('pin'),/already recorded/)
  assert.throws(()=>accept(),/untrusted/)
  guard(state,{...cmd,type:'dispatch.receipt'},ctx)
})

test('receiver floor changes are owner-controlled and irreversible',()=>{
  const {policy,ctx,accept}=fixture('enhanced')
  policy('raise',{floor:'high'})
  assert.throws(()=>accept(),/below/)
  assert.throws(()=>policy('raise',{floor:'standard'}),/reduced/)
  ctx.actor={...ctx.actor,kind:'agent',roles:['owner']}
  assert.throws(()=>policy('revoke'),/owner/)
})

test('formal requires the exact refinement claim and still blocks a signer without a receiver proof',()=>{
  const {body,ctx,d,request,sign}=fixture()
  const report={manifest:{subject:{source:hash(permit),ir:hash(request.ir),target:hash(compile(permit)),policy:hash([])},obligations:[]},
    bundle:{trace:request.trace,changes:[]},ir:request.ir}
  const formal={...d,level:'formal'}
  const q=assure(report,formal,{...ctx,previewAssurance:true}).request
  const submit=(proof:object)=>assure(report,{...formal,checks:[sign({...body,request:hash(q),proof})]},ctx)
  const proof={statement:hash(['execution',q.subject,q.hashes]),refinement:hash(['refinement',q.subject,q.hashes]),target:q.hashes.runtime,axioms:[]}
  assert.throws(()=>submit({...proof,axioms:['extra']}),/receiver kernel/)
  assert.throws(()=>submit({...proof,statement:hash('weak')}),/receiver kernel/)
  assert.throws(()=>submit({...proof,refinement:null}),/receiver kernel/)
  assert.throws(()=>submit(proof),/receiver kernel/)
})

import {create,execute,replay,view} from '../kernel/live.ts'
import {checkRequest} from './index.ts'
import {signCheck} from '../../apps/verifier/assurance.ts'
for(const level of ['high','formal'])test.skipIf(!Bun.which('z3'))('signed '+level+' publication reaches execution and replays after verifier revocation',
  ()=>{
  const [owner,reviewer,publisher]=['Founder','Reviewer','Publisher'].map(name=>({id:crypto.randomUUID(),name}))
  const proof=(user:{id:string})=>({type:'web5.approve.v1',userId:user.id,digest:hash(crypto.randomUUID())})
  const key=keypair(),checker=keypair(),fingerprint=hash(checker.publicKey)
  let book=create(key,{user:owner,proof:proof(owner),name:'Verification'})
  function send(user:{id:string,name:string},type:string,input={}){
    book=execute(book,key,{id:crypto.randomUUID(),user,head:book.head,cmd:{type,...input},proof:proof(user)})
  }
  for(const [user,role] of [[reviewer,'reviewer'],[publisher,'publisher']] as const){
    const grant={roles:[role],tokenHash:hash(crypto.randomUUID())}
    send(owner,'member.invite',{...grant,expiresAt:new Date(Date.now()+86400000).toISOString()})
    send(user,'member.join',grant)
  }
  send(owner,'assurance.pin',{version:1,fingerprint})
  if(level==='formal'){
    assert.throws(()=>send(owner,'assurance.scope',{version:2,scope:{...formalScope(),statements:[]}}),/exact receiver/)
    send(owner,'assurance.scope',{version:2,scope:formalScope()})
  }
  const definition={profile:'process/1',object:'request',objective:'Review request',
    actions:[{id:'submit',role:'applicant',kind:'person',requires:[],independentOf:[],evidence:['statement']}]}
  const draftId='review-me'
  send(owner,'design.draft',{draftId,level,definition,process:definition.object})
  const state=view(book,owner.id),d=state.designer.drafts[0]
  const actors=[...state.actors,
    {id:'internal:revision',kind:'agent',controller:'internal:revision',roles:['designer']},
    {id:'internal:compiler',kind:'system',controller:'internal:compiler',roles:['compiler','runner','registry']}]
  const request=checkRequest(state.designer,d,{hash,actors,assurance:state.assurance,policy:d.policy})
  assert.ok(request)
  const step=(who:{id:string,name:string},action:string,fields={})=>{
    const {revision,packet}=book.state.designer.drafts[0]
    send(who,'design.'+action,{revision,draftId,packet,...fields})
  }
  step(owner,'simulate',{checks:[signCheck(request,checker)]})
  step(reviewer,'review',{note:'Checked assumptions and bounds.',decision:'accept',report:hash(book.state.designer.drafts[0].report)})
  step(publisher,'approve')
  step(publisher,'activate')
  send(owner,'case.open',{process:'request',title:'Test request',caseId:'id-1'})
  send(owner,'case.act',{caseId:'id-1',revision:1,action:'submit',evidence:'Initial statement'})
  send(owner,'assurance.revoke',{version:book.state.assurance.version,fingerprint})
  assert.throws(()=>send(owner,'case.act',{caseId:'id-1',revision:1,action:'submit',evidence:'Data'}),/suspended/)
  assert.equal(replay(book,hash(key.publicKey)).valid,true)
})
