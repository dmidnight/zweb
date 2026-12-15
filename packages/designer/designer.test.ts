import assert from 'node:assert/strict'
import {test} from 'bun:test'
import Ajv from 'ajv/dist/2020.js'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {actors} from '../kernel/actors.ts'
import {initial,apply,compile} from './index.ts'
const examples=['release','permit','purchase','process-change'].map(name=>JSON.parse(readFileSync(new URL('../../examples/'+name+'.json',import.meta.url),'utf8')))
const hash=(x:unknown)=>'sha256:'+createHash('sha256').update(JSON.stringify(x)).digest('hex')
function branch(process='permit',level='standard'){
  const state=initial(examples)
  let n=0
  function step(action:string,principal='ian',data={},ctx={}){
    const d=state.drafts.at(-1)
    apply(state,{type:'design.'+action,draftId:'branch',revision:d?.revision,packet:d?.packet,...data},
      {now:'2026-12-14T00:00:00Z',hash,actor:actors.find(a=>a.id===principal)!,actors,id:'cmd'+(++n),policy:'k1',...ctx})
  }
  step('draft','ian',{process,level})
  const draft=state.drafts[0]
  return {state,step,draft}
}
test('deterministic compiler rejects missing dependencies, cycles and unsupported fields',()=>{
  const a=examples[0]
  assert.deepEqual(compile(a),compile({...a,actions:[...a.actions].reverse()}))
  for(const change of [{requires:['unknown']},{requires:['authorize']},{execute:'invalid'},{id:'constructor'}]){
    const b=structuredClone(a)
    Object.assign(b.actions[0], change)
    assert.throws(()=>compile(b))
  }
})
for(const p of examples) test('simulate and publish '+p.object,()=>{
  const {step,draft,state}=branch(p.object)
  step('simulate')
  assert.equal(draft.report!.bundle.trace.length,p.actions.length)
  step('review','maya',{decision:'accept',note:'Passed'})
  assert.throws(()=>step('approve','ada',{packet:'old'}))
  step('approve','ada')
  assert.throws(()=>step('activate','ada',{}, {policy:'k2'}))
  step('activate','ada')
  assert.equal(state.releases.length,1)
  assert.throws(()=>step('simulate'))
})
test('a saved edit cancels approval, preserves ancestry and prevents stale writes',()=>{
  const {step,draft}=branch()
  step('simulate')
  assert.throws(()=>step('review','maya',{decision:'accept',note:'Bad'},{actor:{...actors[1],controller:'ian'}}))
  step('review','maya',{decision:'accept',note:'OK'})
  const packet=draft.packet
  step('approve','ada')
  step('save','ian',{definition:{...draft.definition,objective:'Updated'},reason:'Change'})
  assert.equal(draft.versions[1].parent,draft.versions[0].digest)
  assert(!draft.approval && !draft.packet)
  assert.throws(()=>step('activate','ada',{packet}))
  assert.throws(()=>step('simulate','ian',{revision:1}))
})
test('no downgrade from formal or unknown verification',()=>{
  for(const level of ['enhanced','high','formal']){
    const {step}=branch('release',level)
    assert.throws(()=>step('simulate'),/Unsupported/)
  }
})
test('the live process-change runs as a pinned case and preserves reviewer returns',()=>{
  const {step,draft}=branch()
  step('simulate')
  assert.throws(()=>step('review','sage',{decision:'accept',note:'Automated review'}),/person/)
  step('review','maya',{decision:'return',note:'Require an inspection memo'})
  assert.throws(()=>step('simulate'),/addresses the review/)
  const definition=structuredClone(draft.definition)
  definition.actions.find(a=>a.id==='inspect')!.evidence.push('memo')
  step('save','ian',{definition,reason:'Collect memo'})
  step('simulate')
  step('review','maya',{decision:'accept',note:'Memo required'})
  step('approve','ada')
  step('activate','ada')
  assert.equal(draft.changeCase.status,'completed')
  assert.deepEqual(draft.changeCase.history.map(e=>e.action),
    ['open','revise','compare','simulate','review','revise','compare','simulate','review','approve','activate'])
})
test('a successor cannot weaken the predecessor approval boundary',()=>{
  const {step,draft}=branch('process-change')
  const definition=structuredClone(draft.definition)
  definition.actions.find(a=>a.id==='approve')!.independentOf=[]
  step('save','ian',{definition,reason:'Remove separation'})
  assert.throws(()=>step('simulate'),/publication rule/)
})
test('a fork inherits verification requirements and explicit ancestry',()=>{
  const {step,draft,state}=branch('release','formal')
  const fork={process:'release',draftId:'new',from:{draftId:draft.id,version:draft.head}}
  assert.throws(()=>step('draft','ian',{...fork,level:'standard'}),/downgrade/)
  step('draft','ian',fork)
  const other=state.drafts.at(-1)!
  assert.equal(other.versions[0].parent,draft.head)
  assert.equal(other.level,'formal')
})
test('concurrent publication invalidates a competing signed packet',()=>{
  const {step,draft,state}=branch()
  step('simulate')
  step('review','maya',{decision:'accept',note:'OK'})
  step('approve','ada')
  const competitor={draftId:'competitor'}
  step('draft','ian',{...competitor,process:'permit'})
  step('simulate','ian',competitor)
  step('review','maya',{...competitor,decision:'accept',note:'OK'})
  step('approve','ada',competitor)
  step('activate','ada',competitor)
  assert.throws(()=>step('activate','ada',{revision:draft.revision,packet:draft.packet}),/base changed/)
  assert.equal(state.releases.length,1)
})
test('manual merge pins both parents and carries authors into withdrawal',()=>{
  const {step,draft,state}=branch()
  const parent=draft.head
  step('draft','june',{process:'permit',draftId:'other',from:{draftId:draft.id,version:parent}})
  const other=state.drafts.at(-1)!
  const merge={revision:draft.revision,definition:draft.definition,reason:'Combine branches',from:{draftId:other.id,version:other.head}}
  assert.throws(()=>step('merge','ian',merge),/differences/)
  step('merge','ian',{...merge,resolved:true})
  const result=draft.versions.at(-1)!
  assert.equal(result.mergeParent,other.head)
  assert.equal(result.parent,parent)
  assert.ok(result.authors.includes('june'))
  step('withdraw','june',{reason:'Superseded',revision:draft.revision})
  assert.throws(()=>step('simulate','ian',{revision:draft.revision}),/withdrawn/)
})

test('verification manifest matches the contract and references executable probes',()=>{
  const {step,draft}=branch()
  step('simulate')
  const {manifest,bundle}=draft.report!
  const validate=new Ajv({strict:true}).compile<{obligations:{evidence:string}[],subject:unknown}>(JSON.parse(readFileSync(
    new URL('../../contracts/verification-manifest.schema.json',import.meta.url),'utf8')))
  assert.ok(validate(manifest),JSON.stringify(validate.errors))
  assert.equal(manifest.obligations[0].evidence,hash(bundle))
  assert.equal(bundle.subject,hash(manifest.subject))
  const inspect=bundle.trace.find((x:{action:string})=>x.action==='inspect')!
  assert.ok(inspect.denied.includes('expired dependency'))
  assert.deepEqual(inspect.scenarios,['return','denial','appeal','reopen'])
})
