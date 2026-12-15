import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {initial,apply,epoch,actorsAt,healthComplete,recoveryPlan} from './index.ts'
import {hash} from '../kernel/index.ts'

const date=(h:number)=>new Date(Date.UTC(2026,3,1)+h*3600000).toISOString()
const directors=['a','b','c']
function setup(collective=true){
  const seats=(names:string[])=>names.map(actor=>({actor,weight:1}))
  const members=['a','b','c','e1','e2','p','r','s','u','v','x','y','z']
  const people=members.map(id=>({id,controller:id,name:id,kind:'person' as const,roles:['member',
    ...(directors.includes(id)?['owner','board','director','steward']:id.startsWith('e')?['executive']:
      id==='p'?['publisher','registrar']:id==='x'?['officer','examiner']:[])]}))
  const g=initial(people,{hash})
  Object.assign(g,{joint:true,requireHealth:true,continuity:{reviewers:['r','s'],voters:['u','v'],delayHours:24}})
  if(collective)g.collective={version:1,board:seats(directors),executives:seats(['e1','e2']),delayHours:24}
  else g.boardSeats=seats(directors)
  let n=0
  const actor=(id:string)=>g.actors.find(a=>a.id===id)!
  const run=(id:string,op:string,params:Record<string,unknown>={},h=0)=>apply(g,{type:'gov.'+op,...params},{id:'step'+(++n),actor:actor(id),hash,now:date(h)})
  return {g,actor,run}
}
for(const dual of [true,false])test('board continuity · '+(dual?'dual':'single')+' chamber, vacancies only, minimum remedy, fresh electorate',()=>{
  const {g,actor,run}=setup(dual)
  const proposal={id:'plan',successors:['x'],evidence:'end documents 1'}
  assert.throws(()=>run('r','recover',proposal),/Structural/)
  run('a','resign',{evidence:'signed departure'})
  assert.equal(recoveryPlan(g).needed,0)
  assert.throws(()=>run('r','recover',proposal),/Structural/)
  run('b','resign',{evidence:'signed departure'})
  assert.equal(recoveryPlan(g).needed,1)
  assert.throws(()=>run('c','propose',{kind:'transfer',title:'Transfer',from:'x',to:'y',role:'officer'}),/frozen/)
  assert.throws(()=>run('r','recover',{...proposal,successors:['x','y']}),/enough/)
  assert.throws(()=>run('r','recover',{...proposal,successors:['s']}),/enough/)
  run('r','recover',proposal)
  const {id,digest}=g.recoveries![0], ref={id,digest}
  assert.throws(()=>run('s','certify',{...ref,evidence:proposal.evidence}),/Independent/)
  run('s','certify',{...ref,evidence:'end documents 2'})
  run('x','acceptSeat',ref)
  run('u','support',ref)
  assert.throws(()=>run('p','restoreBoard',ref,25),/two-thirds/)
  run('v','support',ref)
  assert.throws(()=>run('p','restoreBoard',ref,23),/notice/)
  run('p','restoreBoard',ref,25)
  assert.equal(recoveryPlan(g).needed,0)
  assert.equal(epoch(g,'x','board'),1)
  assert.equal(actor('x').roles.includes('owner'),true)
  assert.equal(actor('a').roles.includes('owner'),false)
  assert.equal(actor('b').roles.includes('owner'),false)
  assert.throws(()=>run('p','restoreBoard',ref,26))
})
test('succession · contested death, refusal, expired certificate and no fallback leave protected powers unchanged',()=>{
  const {g,actor,run}=setup()
  const report={id:'end',from:'a',reason:'death',evidence:'commitment-a'}
  assert.throws(()=>run('r','endSeat',{...report,reason:'boycott'}))
  run('r','endSeat',report)
  const ref={id:'end',digest:g.endings![0].digest}
  run('s','confirmEnd',{...ref,evidence:'commitment-b'})
  run('a','disputeEnd',{...ref,evidence:'response'})
  assert.throws(()=>run('p','closeSeat',ref,26))
  assert(actor('a').roles.includes('owner'))
  run('r','endSeat',{...report,id:'end2',from:'b'})
  const next={id:'end2',digest:g.endings![0].digest}
  run('s','confirmEnd',{...next,evidence:'commitment-b'})
  assert.throws(()=>run('p','closeSeat',next,200))
  run('p','closeSeat',next,26)
  assert(!actor('b').roles.includes('owner'))
  delete g.continuity
  run('c','resign',{evidence:'resignation'})
  assert.throws(()=>run('r','recover',{}),/frozen/)
})
test('joint transfer · board replacement moves linked duties without outgoing signature',()=>{
  const {g,actor,run}=setup()
  run('b','propose',{kind:'transfer',id:'move',from:'a',to:'x',role:'board',title:'Board transfer'})
  const ref={id:'move',digest:g.proposals[0].digest}
  for(const id of ['b','c'])run(id,'vote',{...ref,choice:'yes'})
  run('x','accept',ref)
  run('p','activate',ref)
  for(const role of ['owner','steward','board','director']){
    assert(!actor('a').roles.includes(role))
    assert(actor('x').roles.includes(role))
    assert.equal(epoch(g,'x',role),1)
  }
})
test('duty coverage · leave, intersecting health gaps, expiry and verified restoration',()=>{
  const {g,actor,run}=setup()
  run('x','leave',{role:'officer',until:date(2),evidence:'approved'})
  assert.throws(()=>run('x','approveLeave',{id:g.leave![0].id}),/independent/)
  run('c','approveLeave',{id:g.leave![0].id})
  const request={id:'duty',from:'x',to:'y',role:'officer',reason:'Service gap'}
  assert.throws(()=>run('a','inquire',request),/Leave/)
  run('a','inquire',request,3)
  const item=g.inquiries[0]
  const act=(a:string,action:string,evidence:string,time:number,p:Record<string,unknown>={})=>run(a,action,{id:'duty',digest:item.digest,evidence,...p},time)
  act('a','notice','mail receipt',4,{channel:'mail'})
  act('b','notice','phone receipt',5,{channel:'phone'})
  act('c','outage','incident one',20,{start:date(8),end:date(14)})
  act('c','outage','incident two',20,{start:date(12),end:date(17)})
  assert.equal(item.due,date(38))
  act('c','health','first period',38,{start:date(5),end:date(8)})
  assert(!healthComplete(item))
  assert.throws(()=>act('a','attest','first witness',39),/Healthy/)
  act('c','health','second period',39,{start:date(17),end:date(38)})
  assert(healthComplete(item))
  act('a','attest','first witness',39)
  act('b','attest','second witness',39)
  act('y','accept','accept',39)
  act('c','cover','qualified',40)
  assert(actor('x').roles.includes('examiner'))
  const signers=(h:number)=>actorsAt(g,date(h)).filter(a=>a.roles.includes('officer')).map(a=>a.id)
  assert.deepEqual(signers(41),['y'])
  assert.deepEqual(signers(208),[])
  act('c','restore','verified',209)
  assert.deepEqual(signers(209),['x'])
  assert.equal(epoch(g,'x','officer'),2)
})
