import { test } from 'bun:test'
import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { actors } from '../kernel/actors.ts'
import { initial, apply, actorsAt, epoch, tally } from './index.ts'

const hash = (value:unknown)=>'sha256:'+createHash('sha256').update(JSON.stringify(value)).digest('hex')
const at = (hours:number)=>new Date(Date.UTC(2026,0,1,hours)).toISOString()

function setup(formed=true,seed=actors) {
  const members=seed.map(actor=>{
    assert.ok(actor.name)
    return {...actor,name:actor.name}
  })
  const g=initial(members,{formed,name:'North District',now:at(0),nonce:'org1',hash})
  let n=0, elapsed=0
  const run=(id:string,type:string,fields:Record<string,unknown>={})=>{
    const actor=actorsAt(g,at(elapsed)).find(a=>a.id===id)!
    apply(g,{type:'gov.'+type,...fields},{actor,id:'r'+(++n),now:at(elapsed),hash})
  }
  return {g,run,tick:(hours:number)=>{elapsed+=hours}}
}

test('founding binds one packet to every signer and consumes bootstrap privileges',()=>{
  const {g,run}=setup(false)
  const packet={digest:g.formation.digest}
  assert.throws(()=>run('ada','consent',packet))
  run('ian','consent',packet)
  run('maya','consent',packet)
  assert.throws(()=>run('ian','constitute',packet))
  run('ian','withdraw',packet)
  assert.equal(g.formation.consents.length,0)
  assert.throws(()=>run('sol','consent',packet))
  run('ian','found',{name:'South District',charter:{...g.charter,threshold:75}})
  const next={digest:g.formation.digest}
  for(const id of ['ian','maya','sol'])run(id,'consent',next)
  run('sol','constitute',next)
  assert.equal(g.formed,true)
  assert.equal(g.name,'South District')
  assert.equal(g.history[0].digest,next.digest)
  assert.throws(()=>run('sol','found',{name:'Another'}))
})

test('old charter governs its successor and stales competing decisions',()=>{
  const {g,run}=setup(true,actors.filter(a=>!a.roles.includes('member')))
  const propose=(id:string)=>run('ian','propose',{id,title:'Higher threshold',kind:'amend',
    charter:{...g.charter,threshold:100}})
  propose('A')
  propose('B')
  const [p,a]=g.proposals
  const packet={id:'B',digest:p.digest}
  assert.throws(()=>run('ian','vote',{...packet,digest:a.digest,choice:'yes'}))
  run('ian','vote',{...packet,choice:'yes'})
  assert.throws(()=>run('ian','vote',{...packet,choice:'yes'}))
  assert.throws(()=>run('ada','activate',packet))
  run('maya','vote',{...packet,choice:'yes'})
  assert.equal(tally(g,p).passed,true)
  run('ada','activate',packet)
  assert.equal(g.version,2)
  assert.equal(g.history[0].charter.threshold,66)
  assert.equal(a.status,'stale')
  assert.throws(()=>run('ada','activate',{id:'A',digest:a.digest}))
  propose('C')
  const next=tally(g,g.proposals[0])
  assert.ok('needed' in next)
  assert.equal(next.needed,3)
})

test('amendment requires independently controlled votes and an independent publisher',()=>{
  const {g,run}=setup(true,actors.filter(a=>!a.roles.includes('member')).map(a=>a.id==='maya'?{...a,controller:'ian'}:a))
  run('ada','propose',{id:'a',kind:'amend',title:'New terms',charter:g.charter})
  const packet={id:'a',digest:g.proposals[0].digest}
  for(const id of ['ian','maya'])run(id,'vote',{...packet,choice:'yes'})
  assert.equal(tally(g,g.proposals[0]).passed,false)
  run('sol','vote',{...packet,choice:'yes'})
  assert.throws(()=>run('ada','activate',packet))
})

test('ordinary replacement requires acceptance, fences only the relevant role, preserves genesis',()=>{
  const {g,run}=setup()
  run('ian','propose',{id:'a',kind:'transfer',title:'Transfer buyer',role:'buyer',from:'ian',to:'eli'})
  const packet={id:'a',digest:g.proposals[0].digest}
  assert.throws(()=>run('ian','vote',{...packet,choice:'yes'}))
  for(const id of ['maya','sol'])run(id,'vote',{...packet,choice:'yes'})
  assert.throws(()=>run('ada','activate',packet))
  run('eli','accept',{id:'a'})
  run('ada','activate',packet)
  assert.equal(g.version,1)
  assert.equal(epoch(g,'ian','buyer'),1)
  assert.equal(epoch(g,'ian','owner'),0)
  assert.equal(epoch(g,'eli','buyer'),1)
  assert.equal(hash(g.formation.packet),g.formation.digest)
  assert.ok(!g.actors.find(a=>a.id==='ian')!.roles.includes('buyer'))
  assert.ok(g.actors.find(a=>a.id==='eli')!.roles.includes('buyer'))
})

function openInquiry() {
  const data=setup()
  const {g,run}=data
  const item={id:'inquiry'}
  run('ian','inquire',{...item,role:'designer',from:'june',to:'sol',reason:'Missed scheduled check-in'})
  run('sol','accept',item)
  run('ian','notice',{...item,channel:'mail',evidence:'receipt-1'})
  assert.throws(()=>run('ian','notice',{...item,channel:'phone',evidence:'receipt-2'}))
  run('maya','notice',{...item,channel:'phone',evidence:'receipt-2'})
  return {...data,item,i:g.inquiries[0]}
}

test('notice, corroboration and restoration use independent actors and duty epochs',()=>{
  const {g,run,tick,item,i}=openInquiry()
  tick(24)
  run('eli','outage',{...item,start:at(2),end:at(7),evidence:'incident-1'})
  run('eli','outage',{...item,start:at(5),end:at(9),evidence:'incident-2'})
  assert.equal(i.due,at(31))
  assert.throws(()=>run('ian','attest',{...item,evidence:'source-1'}))
  tick(7)
  run('ian','attest',{...item,evidence:'source-1'})
  assert.throws(()=>run('maya','attest',{...item,evidence:'source-1'}))
  assert.throws(()=>run('eli','cover',item))
  run('maya','attest',{...item,evidence:'source-2'})
  run('eli','cover',item)
  assert.ok(i.until)
  assert.equal(i.until,at(31+168))
  const roles=(id:string,time:string)=>actorsAt(g,time).find(a=>a.id===id)!.roles
  assert.ok(roles('sol',at(31)).includes('designer'))
  assert.ok(!roles('june',at(31)).includes('designer'))
  assert.ok(roles('june',at(31)).includes('buyer'))
  tick(168)
  assert.ok(!roles('sol',i.until).includes('designer'))
  assert.ok(!roles('june',i.until).includes('designer'))
  assert.throws(()=>run('eli','restore',{...item,evidence:'x'}))
  assert.equal(g.roster,1)
  assert.equal(i.status,'covered')
  run('eli','restore',item)
  assert.ok(roles('june',i.until).includes('designer'))
  assert.equal(epoch(g,'june','designer'),2)
  assert.equal(epoch(g,'sol','designer'),2)
})

test('response or challenge halts involuntary coverage and elapsed time alone never transfers',()=>{
  for(const action of ['respond','challenge']) {
    const {g,run,tick,item}=openInquiry()
    tick(200)
    assert.throws(()=>run('eli','cover',item))
    run('june',action,item)
    assert.throws(()=>run('ian','attest',{...item,evidence:'source-1'}))
    if(action==='challenge') {
      assert.throws(()=>run('ian','respond',item))
      run('june','respond',item)
      assert.equal(g.inquiries[0].status,'responded')
    }
    assert.equal(g.roster,0)
  }
})

test('the board and director can replace a missing publisher without self-approval',()=>{
  const {g,run}=setup()
  const change={kind:'transfer',title:'Replace publisher',role:'publisher',from:'ada',to:'alex',id:'new'}
  assert.throws(()=>run('ian','propose',{...change,to:'eli'}))
  run('ian','propose',change)
  const packet={id:'new',digest:g.proposals[0].digest}
  for(const id of ['ian','maya'])run(id,'vote',{...packet,choice:'yes'})
  run('alex','accept',packet)
  assert.throws(()=>run('ada','activate',packet))
  run('eli','activate',packet)
  assert.equal(g.actors.find(a=>a.roles.includes('publisher'))!.id,'alex')
})

function collective(kind:'paired'|'slate') {
  const data=setup()
  const {g,run}=data
  const change=kind==='paired'?{delayHours:1,charter:{...g.charter,threshold:51}}:{successors:['alex','pat']}
  run('ian','propose',{id:'motion',title:'Collective decision',kind,...change})
  const p=g.proposals[0]
  const packet={id:p.id,digest:p.digest}
  const yes=(id:string)=>run(id,'vote',{...packet,choice:'yes'})
  return {...data,p,yes,packet}
}

test('A18 · independent weighted chambers and predecessor delay protect a paired amendment',()=>{
  const {g,run,tick,yes,p,packet}=collective('paired')
  assert.throws(()=>run('ian','propose',{kind:'amend',title:'Bypass',charter:g.charter}))
  for(const actor of ['ian','maya','sol','eli'])yes(actor)
  const result=tally(g,p)
  assert.ok('chambers' in result && result.chambers)
  assert.equal(result.chambers.board.yes,4)
  assert.equal(result.chambers.executives.yes,2)
  assert.equal(result.passed,false)
  assert.throws(()=>run('ada','activate',packet))
  yes('june')
  tick(23)
  assert.throws(()=>run('ada','activate',packet))
  tick(1)
  assert.throws(()=>run('ian','activate',packet))
  run('ada','activate',packet)
  assert.equal(g.charter.threshold,51)
  assert.equal(g.collective!.delayHours,1)
  assert.equal(g.collective!.version,2)
  assert.equal(g.version,2)
  assert.throws(()=>run('ada','activate',packet))
})

test('A18 · leadership replacement has no executive veto and no partial grant',()=>{
  const {g,run,tick,yes,p,packet}=collective('slate')
  assert.throws(()=>yes('eli'))
  assert.throws(()=>run('eli','dispute',{...packet,evidence:'Attempt to veto recall'}))
  yes('ian')
  yes('maya')
  run('alex','accept',packet)
  tick(24)
  assert.throws(()=>run('ada','activate',packet))
  assert.equal(g.roster,0)
  run('pat','accept',packet)
  run('ada','activate',packet)
  assert.equal(p.status,'activated')
  assert.deepEqual(g.collective!.executives.map(s=>s.actor),['alex','pat'])
  assert.equal(epoch(g,'eli','executive'),1)
  assert.equal(epoch(g,'eli','director'),0)
  assert.equal(epoch(g,'alex','executive'),1)
  assert.equal(hash(g.formation.packet),g.formation.digest)
})

test('A18 · disputed or expired electorates do not authorize activation',()=>{
  for(const dispute of [true,false]) {
    const {run,tick,yes,packet}=collective('paired')
    for(const actor of ['ian','maya','eli','june'])yes(actor)
    if(dispute) run('pat','dispute',{...packet,evidence:'Roster discrepancy'})
    tick(dispute?24:720)
    assert.throws(()=>run('ada','activate',packet))
  }
})
