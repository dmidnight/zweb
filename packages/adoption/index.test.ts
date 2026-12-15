import {initial as initialCases} from '../cases/index.ts'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {actors} from '../kernel/actors.ts'
import {initial,apply,sample,inspect} from './index.ts'
const now='2026-12-14T17:00:00.000Z'
function setup() {
  const ctx={actors:structuredClone(actors),now,definitions:[JSON.parse(readFileSync(new URL('../../examples/permit.json',import.meta.url),'utf8'))],
    hash:(v:unknown)=>'sha256:'+createHash('sha256').update(JSON.stringify(v)).digest('hex'),cases:initialCases()}
  const state=initial()
  let n=0
  function run(actor:string,type:string,extra:Record<string,unknown>={}) {
    const b=state.batches[0]
    return apply(state,{type:'adopt.'+type,batchId:b?.id,snapshotHash:b?.snapshot,revision:b?.revision,
      cutoff:b?.cutoff,reference:'receipt',stopId:b?.stopped?.id,generation:b?.admitted?.writerGeneration,...extra},
    {...ctx,id:'r'+(++n),actor:ctx.actors.find(a=>a.id===actor)})
  }
  return {ctx,run,state}
}
test('handover · duplicate extract, source stop, appointment, liability and no historical decision replay',()=>{
  const {state,run,ctx}=setup()
  const snapshot=sample(now)
  run('ian','stage',{snapshot})
  const b=state.batches[0]
  assert.equal(b.objects.length,2)
  assert.equal(b.deliveries[1].status,'duplicate')
  assert.equal(b.pendingCents,8400)
  assert.throws(()=>run('ada','admit'),/independent source-stop/)
  assert.throws(()=>run('sol','stop',{cutoff:now}),/cutoff/)
  run('sol','stop')
  assert.throws(()=>run('ada','admit',{revision:1}),/Refresh/)
  run('ada','admit')
  assert.equal(b.status,'active')
  assert.equal(ctx.cases.items.length,0)
  assert.throws(()=>run('ian','open',{key:'P-42',generation:'stale'}),/writer/)
  run('ian','open',{key:'P-42'})
  assert.throws(()=>run('ian','open',{key:'P-42'}),/linked/)
  assert.equal(ctx.cases.items[0].history.length,1)
  assert.deepEqual(ctx.cases.items[0].facts,{})
  assert.deepEqual(ctx.cases.items[0].effects,[])
  assert.equal(b.objects[0].deadline,snapshot.rows[0].deadline)
  assert.equal(b.objects[0].appeal,true)
  const settle={key:'P-42',provider:'billing-781',outcome:'confirmed'}
  assert.throws(()=>run('sol','settle',{...settle,provider:'another'}),/Provider/)
  run('sol','settle',settle)
  assert.throws(()=>run('sol','settle',settle),/already/)
  assert.throws(()=>run('ian','stage',{snapshot}),/already/)
})
test('handover · altered duplicate, out of order, and balance mismatches prevent cutover',()=>{
  for(const mutate of [(s:ReturnType<typeof sample>)=>s.rows[1].title='changed',(s:ReturnType<typeof sample>)=>s.rows[0].version=3,(s:ReturnType<typeof sample>)=>s.controls.pendingCents=0]) {
    const {run,state}=setup()
    const snapshot=sample(now);mutate(snapshot)
    run('ian','stage',{snapshot})
    assert(state.batches[0].issues.length)
    assert.throws(()=>run('sol','stop'),/discrepancies/)
    run('ian','discard')
  }
})
test('handover · credentials excluded and actor independence required',()=>{
  const {ctx,run}=setup()
  const snapshot=sample(now)
  assert.throws(()=>inspect({...snapshot,grants:['all']},ctx),/Unrecognized/)
  assert.throws(()=>run('atlas','stage',{snapshot}),/Requires/)
  run('ian','stage',{snapshot})
  ctx.actors.find(a=>a.id==='sol')!.controller='ian'
  assert.throws(()=>run('sol','stop'),/independent/)
})
