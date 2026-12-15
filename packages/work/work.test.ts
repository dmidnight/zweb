import type {Actor,Command,Task} from './types.ts'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {apply,initial} from './index.ts'

function setup(){
  const actor=(role:string)=>({id:role,name:role,roles:[role],kind:role==='owner'?'person':'agent',controller:role})
  const actors=['owner','reviewer','analyst','runner','developer'].map(actor)
  const state=initial(actors)
  const m=state.missions[0]
  let i=0
  function act(who:string|Actor,type:string,params:Partial<Command>={},hour=0) {
    const ctx={actor:typeof who==='string'?actor(who):who,actors,now:new Date(hour*3600000).toISOString(),id:'id'+(++i),hash:JSON.stringify}
    apply(state,{type:'work.'+type,missionId:m.id,...params},ctx)
  }
  const claim= (t:Task)=>act(t.role,'claim',{taskId:t.id,fence:t.fence})
  const submit= (t:Task)=>act(t.role,'submit',{taskId:t.id,fence:t.fence,leaseId:t.lease!.id,cost:20,body:'result',evidence:'trace'})
  const review= (t:Task)=>act('reviewer','review',{taskId:t.id,digest:t.results.at(-1)!.digest,evidence:'verified',verdict:'accept'})
  return {act,m,claim,submit,review}
}
test('work · parallel tasks retain results and require separate reviewers',()=>{
  const {m,act,claim,submit,review}=setup()
  const [a,b,c,d]=m.tasks
  claim(a);claim(b)
  assert.equal(m.reserved,a.cap+b.cap)
  submit(b);submit(a)
  assert.throws(()=>act({roles:['reviewer'],id:'other',controller:a.role},'review',{
    taskId:a.id,digest:a.results[0].digest,verdict:'accept',evidence:'claim'
  }),/independent/)
  review(a);review(b)
  assert.equal(m.reserved,0)
  assert.equal(m.spent,40)
  assert.equal(c.status,'ready')
  assert.equal(d.status,'blocked')
  claim(c);submit(c);review(c)
  assert.equal(d.status,'ready')
})
test('work · pause holds exposure until reconciled, stale leases cannot finish',()=>{
  const {m,act,claim}=setup()
  const [t]=m.tasks
  claim(t)
  const old={taskId:t.id,fence:t.fence,leaseId:t.lease!.id,cost:3,body:'x',evidence:'tx'}
  act('owner','pause')
  act('owner','resume')
  assert.equal(m.reserved,t.cap)
  assert.equal(t.status,'uncertain')
  act('owner','reconcile',old)
  assert.equal(m.reserved,0)
  claim(t)
  assert.throws(()=>act(t.role,'submit',old),/Stale/)
  assert.throws(()=>act('owner','reconcile',old),/matching/)
  assert.equal(m.spent,3)
})
test('work · held funds count against budget, expiry blocks submission',()=>{
  const {act,m,claim}=setup()
  const [a,b]=m.tasks
  m.budget=b.cap
  claim(a)
  assert.throws(()=>claim(b),/budget/)
  assert.throws(()=>act(a.role,'submit',{taskId:a.id,fence:a.fence,leaseId:a.lease!.id},1),/expired/)
  assert.equal(m.reserved,a.cap)
})
test('work · memory correction retracts dependent approvals and stale outcomes',()=>{
  const {act,m,claim,submit,review}=setup()
  act('analyst','note',{body:'prior',category:'observation',source:'old'})
  act('owner','propose',{role:'runner',title:'additional',criteria:'complete',cap:200,sources:[m.memory[0].id]})
  act('owner','propose',{role:'analyst',title:'dependent',criteria:'complete',cap:250,requires:[m.tasks[4].id]})
  for(const t of m.tasks){claim(t);submit(t);review(t)}
  act('owner','observe',{measurement:'10 hours',guardrail:'worse',evidence:'record'})
  act('analyst','note',{body:'revised',category:'observation',source:'new',replaces:m.memory[0].id})
  assert.equal(m.tasks[4].status,'ready')
  assert.equal(m.tasks[5].status,'blocked')
  assert.equal(m.tasks[2].status,'accepted')
  assert.equal(m.outcomes[0].stale,true)
})
