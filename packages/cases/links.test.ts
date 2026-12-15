import {test} from 'bun:test'
import assert from 'node:assert/strict'
import * as engine from './index.ts'
import * as links from './links.ts'
import {hash} from '../kernel/index.ts'

const now='2026-01-01T00:00:00.000Z'
const expires='2026-01-01T00:01:00.000Z'
const step=(id:string,requires:string[]=[],effect?:string)=>({id,requires,role:'operator',kind:'person' as const,evidence:['record'],independentOf:[],effect})
const definition={profile:'process/1' as const,object:'form',actions:[step('source'),step('paid'),step('result',['source'],'issue')]}
function trial(){
  const state={cases:engine.initial(),designer:{drafts:[] as {process:string,firstParty:boolean}[]}}
  let sequence=0
  const get=(id:string)=>state.cases.items.find(c=>c.id===id)!
  function run(caseId:string,action?:string,extra:Record<string,unknown>={},at=now,actorId='operator'){
    const ctx={hash,definitions:[definition],now:at,id:'event'+(++sequence),actor:{id:actorId,controller:actorId,kind:'person' as const,roles:['operator']}}
    const next=structuredClone(state)
    const cmd=action?{type:'case.act',action,caseId,revision:get(caseId).revision,evidence:'Record',...extra}:
      {type:'case.open',caseId,process:'form',title:'Case '+caseId}
    if(!links.apply(next,cmd,ctx))engine.apply(next.cases,cmd,ctx)
    links.afterApply(next,cmd,ctx)
    Object.assign(state,next)
    return {caseId,action,eventId:ctx.id}
  }
  for(const id of ['a','b','c'])run(id)
  return {run,get,state}
}

test('A05 · exact dependencies survive unrelated work and invalidate downstream branches through multiple cases',()=>{
  const {get,run}=trial()
  const a=run('a','source')
  run('b','source',{links:[a]})
  const b=run('b','result')
  run('c','source',{links:[b]})
  run('c','result')
  run('c','paid')
  run('a','paid')
  assert.equal(get('c').status,'completed')
  const replacement=run('a','source')
  for(const id of ['b','c']){
    assert.equal(get(id).facts.source,undefined)
    assert.equal(get(id).facts.result,undefined)
    assert.equal(get(id).effects[0].status,'cancelled')
    assert.equal(get(id).history.at(-1)!.type,'case.invalidate')
  }
  assert.ok(get('c').facts.paid)
  assert.throws(()=>run('b','source'),/all linked/)
  assert.throws(()=>run('b','source',{links:[a]}),/changed/)
  run('b','source',{links:[replacement]})
  assert.throws(()=>run('c','source',{links:[b]}),/changed/)
})

test('A05 · signed revocation requires the current fact and authorized actor, cycles and first-party links fail closed',()=>{
  const {get,run,state}=trial()
  const a=run('a','source')
  state.designer.drafts.push({process:'form',firstParty:true})
  assert.throws(()=>run('b','source',{links:[a]}),/First-party/)
  state.designer.drafts=[]
  run('b','source',{links:[a]})
  const child=run('b','result')
  assert.throws(()=>run('a','source',{links:[child]}),/Cyclic/)
  const revoke={type:'case.revoke',eventId:a.eventId}
  assert.throws(()=>run('a','source',revoke,now,'another'),/issuing person/)
  run('a','source',revoke)
  assert.throws(()=>run('a','source',revoke),/no longer current/)
  assert.equal(get('b').facts.source,undefined)
})

test('A23 · inherited expiry includes local ancestors and is effective on read even without a timer',()=>{
  const {get,run}=trial()
  run('a','source',{validUntil:expires})
  const parent=run('a','result')
  run('b','source',{links:[parent]})
  const child=run('b','result')
  run('c','source',{links:[child]})
  assert.equal(get('c').facts.source.validUntil,expires)
  assert.equal(engine.project(get('c'),expires).facts.source,undefined)
  assert.throws(()=>run('c','result',{},expires),/Requires/)
  assert.throws(()=>run('c','source',{links:[child]},expires),/changed/)
})

test('A23 · independent history walk agrees after both orders of sibling submissions, corrections and expiry',()=>{
  // Derive valid support by walking immutable submissions rather than reading
  // mutable facts, generated invalidation entries or projected status.
  type Event = engine.Event
  function independent(records:{id:string,history:Event[]}[],at:string){
    const latest=new Map<string,Event>()
    const events=new Map<string,Event>()
    const slot=(item:string,action:string)=>item+'#'+action
    for(const c of records)for(const e of c.history){
      if(e.type==='case.act' && e.outcome==='accept'){
        latest.set(slot(c.id,e.action),e)
        events.set(e.id,e)
      }
      if(e.type==='case.revoke'){
        const revoked=events.get(e.support[0])
        assert.ok(revoked)
        latest.delete(slot(c.id,revoked.action))
      }
    }
    function current(e:Event|undefined):boolean{
      if(!e || latest.get(slot(e.caseId,e.action))!==e)return false
      if(e.validUntil && Date.parse(e.validUntil)<=Date.parse(at))return false
      return e.support.every(id=>current(events.get(id))) &&
        (e.links||[]).every(l=>current(events.get(l.eventId)))
    }
    return [...latest].filter(([,e])=>current(e)).map(([k])=>k).sort()
  }
  const snapshots=[]
  for(const order of [['b','c'],['c','b']]){
    const {get,run,state}=trial()
    const source=run('a','source',{validUntil:expires})
    for(const id of order){
      run(id,'source',{links:[source]})
      run(id,'result')
      run(id,'paid')
    }
    const compare=(at:string)=>{
      const actual=state.cases.items.flatMap(c=>Object.keys(engine.project(c,at).facts).map(a=>c.id+'#'+a)).sort()
      assert.deepEqual(actual,independent(state.cases.items,at))
      return actual
    }
    compare(now)
    compare(expires)
    run('b','source',{links:[source]})
    compare(now)
    run('a','source',{type:'case.revoke',eventId:source.eventId})
    snapshots.push(compare(now))
    assert.ok(get('b').facts.paid&&get('c').facts.paid)
  }
  assert.deepEqual(snapshots[0],snapshots[1])
})
