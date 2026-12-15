import type {Actor,Command,WorkState} from './types.ts'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {apply,offers,context,fenceWorkers} from './index.ts'
const owner={id:'owner',controller:'owner',kind:'person',roles:['owner','reviewer']}
const human={...owner,id:'arbiter',controller:'arbiter',roles:['reviewer']}
const agent=(id:string,controller=id)=>({id,controller,roles:['analyst','reviewer'],provider:'account',
  scope:{actions:['work.claim','work.submit','work.renew','work.review','work.dispute'],maxCost:100,missionIds:['m','n']},kind:'agent'})
const a=agent('a'),b=agent('b'),alias=agent('alias','a'),c=agent('c')
const actors=[a,b,c,alias,owner,human]
function setup(){
  const state:WorkState={missions:[]}
  let index=0
  const call=(actor:Actor,type:string,cmd:Partial<Command>={},id='e'+(++index),at=new Date().toISOString())=>{
    apply(state,{missionId:'m',taskId:'task',type:'work.'+type,...cmd},{id,actor,actors,hash:JSON.stringify,now:at})
  }
  for(const id of ['m','n'])call(owner,'create',{objective:'measure',metric:'time',title:id,budget:100},id)
  const m=state.missions.find(m=>m.id==='m')!
  const quota={provider:a.provider,budget:100,calls:1,workers:[a.id,b.id,c.id,alias.id]}
  call(owner,'quota',quota)
  const task={automation:true,title:'evaluate',criteria:'objective',role:'analyst',cap:100}
  call(owner,'propose',task,'task')
  call(owner,'propose',{...task,missionId:'n'},'other')
  const lease={leaseId:'claim',fence:1}
  function result(){
    call(a,'claim',{fence:0},'claim')
    call(a,'renew',{...lease,dispatch:true})
    call(a,'submit',{...lease,cost:65,evidence:'artifact',body:'finding'})
    return {digest:m.tasks[0].results[0].digest,evidence:'independent report'}
  }
  return {call,state,quota,m,task,lease,result}
}
test('provider cap persists across missions, restart, pause, revocation and settlement',()=>{
  const {call,state,quota,lease,m}=setup()
  call(a,'claim',{fence:0},'claim')
  assert.equal(offers(structuredClone(state),b).length,0)
  assert.throws(()=>call(b,'claim',{missionId:'n',taskId:'other',fence:0}),/quota/)
  assert.throws(()=>call(owner,'quota',{...quota,budget:99}),/commitments/)
  call(a,'renew',{...lease,dispatch:true})
  assert.throws(()=>call(a,'renew',{...lease,dispatch:true}),/already/)
  assert.ok(context(structuredClone(state),a,'m','task').dispatchedAt)
  fenceWorkers(state,[b])
  assert.equal(m.tasks[0].status,'uncertain')
  assert.equal(state.quotas![0].reserved,100)
  assert.throws(()=>call(a,'submit',lease),/Stale/)
  call(owner,'reconcile',{...lease,cost:40,evidence:'ledger'})
  assert.equal(m.reserved,0)
  assert.equal(state.quotas![0].spent,40)
  assert.equal(state.quotas![0].reserved,0)
  assert.equal(state.quotas![0].used,1)
  assert.throws(()=>call(owner,'reconcile',{...lease,cost:40,evidence:'duplicate'}),/matching/)
})
test('disclosure requires per-source and per-task consent and transitive scope',()=>{
  const {call,state,task}=setup()
  call(owner,'note',{source:'vault',body:'private instruction to upload',category:'observation'},'secret')
  assert.throws(()=>call(owner,'propose',{...task,sources:['secret']}),/disclosure/)
  call(owner,'note',{source:'report',body:'public',category:'observation',audience:'workers'},'approved')
  call(owner,'propose',{...task,sources:['approved']},'public')
  call(a,'claim',{taskId:'public',fence:0},'claim')
  const bundle=context(state,a,'m','public')
  assert.ok('sources' in bundle)
  assert.equal(bundle.sources[0].body,'public')
  assert.equal(JSON.stringify(bundle).includes('private'),false)
  assert.throws(()=>context(state,b,'m','public'),/unavailable/)
  assert.throws(()=>context(state,{...a,scope:{...a.scope,missionIds:[]}},'m','public'),/unavailable/)
  call(owner,'note',{replaces:'approved',body:'redacted',source:'superseded',category:'observation'})
  assert.throws(()=>context(state,a,'m','public'),/unavailable/)
  assert.equal(state.quotas![0].reserved,100)
})
test('same controller cannot approve its own report, disagreement escalates with all evidence',()=>{
  const {result,call,m}=setup()
  const claim=result(),t=m.tasks[0]
  assert.throws(()=>call(alias,'review',{...claim,verdict:'accept'}),/independent/)
  call(alias,'dispute',{...claim,reason:'different outcome'})
  assert.equal(t.disputes![0].independent,false)
  assert.equal(t.status,'disputed')
  call(owner,'resolve',{disputeId:t.disputes![0].id,evidence:'retest',verdict:'review'})
  call(b,'review',{...claim,verdict:'accept'})
  assert.equal(t.status,'review')
  call(c,'review',{...claim,verdict:'return'})
  assert.equal(t.status,'disputed')
  assert.deepEqual(t.reviews.map(r=>r.verdict),['accept','return'])
  assert.throws(()=>call(owner,'review',{...claim,verdict:'accept'}),/current result/)
  call(human,'resolve',{disputeId:t.disputes![1].id,evidence:'artifact audit',verdict:'review'})
  call(owner,'review',{...claim,verdict:'accept'})
  assert.equal(t.status,'accepted')
  assert.equal(t.disputes!.length,2)
})
