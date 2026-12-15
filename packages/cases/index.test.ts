import assert from 'node:assert/strict'
import {test} from 'bun:test'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {initial,apply,available,permissions,project} from './index.ts'
import {actors} from '../kernel/actors.ts'

const hash = (x:unknown) => 'sha256:'+createHash('sha256').update(JSON.stringify(x)).digest('hex')
const at = (day:number)=>new Date(Date.UTC(2026,0,day)).toISOString()
const who=(id:string)=>actors.find(a=>a.id===id)!
function demo(name='release') {
  const definition=JSON.parse(readFileSync(new URL('../../examples/'+name+'.json',import.meta.url),'utf8'))
  const state=initial()
  let sequence=0
  const env={definitions:[definition],actors,hash,now:at(1)}
  function issue(user:string,cmd:{type:string}&Record<string,unknown>,patch:Record<string,unknown>={}) {
    const ctx={...env,id:'req-'+(++sequence),actor:who(user),...patch}
    return apply(state,{caseId:'case',revision:state.items[0]?.revision??0,evidence:'fixture evidence',...cmd},ctx)
  }
  issue('ian',{type:'case.open',title:'Example',process:name})
  const item=state.items[0]
  const submit=(user:string,action:string,changes:Record<string,unknown>={},patch?:Record<string,unknown>)=>issue(user,{type:'case.act',action,...changes},patch)
  const steps=(user:string)=>available(state,'case',{...env,actor:who(user)})
  return {env,state,definition,item,steps,issue,submit}
}

test('case · a definition is pinned, invalid or unauthorized attempts leave no writes',()=>{
  const {item,submit,steps,definition}=demo()
  definition.actions[0].role='owner'
  assert.equal(steps('atlas')[0].eligible,true)
  const baseline=structuredClone(item)
  assert.throws(()=>submit('ian','implement',{role:'developer',actor:'atlas'}))
  assert.throws(()=>submit('atlas','implement',{evidence:'  '}))
  assert.throws(()=>submit('ian','authorize'))
  assert.throws(()=>submit('atlas','unknown'))
  assert.deepEqual(item,baseline)
  submit('atlas','implement')
  assert.throws(()=>submit('sage','review',{}, {actor:{...who('sage'),controller:'atlas'}}),/independent/)
  assert.throws(()=>submit('sage','review',{}, {actor:{...who('sage'),active:false}}),/current principal/)
  assert.throws(()=>submit('sage','review',{}, {actor:{...who('sage'),controller:null}}))
  item.definition.actions[0].role='owner'
  assert.throws(()=>submit('sage','review'),/lock/)
})

test('case · concurrent sibling commits bind exact support and keep final approval strict',()=>{
  const orders:[[string,string],[string,string]][]=[[['sage','review'],['forge','test']],[['forge','test'],['sage','review']]]
  for (const [first,second] of orders) {
    const {item,submit}=demo()
    const candidate=submit('atlas','implement')
    const pin={revision:item.revision,support:[candidate.id]}
    submit(...first,pin)
    assert.throws(()=>submit(...second,{...pin,support:['forged']}),/Stale/)
    submit(...second,pin)
    assert.throws(()=>submit('ian','authorize',{revision:pin.revision}),/Stale/)
    submit('ian','authorize')
    assert.equal(item.status,'completed')
    assert.equal(item.effects[0].status,'queued')
    const correction=submit('atlas','implement')
    assert.deepEqual(correction.invalidated,['authorize','implement','review','test'])
    assert.equal(item.effects[0].status,'cancelled')
    assert.deepEqual(Object.keys(item.facts),['implement'])
    assert.throws(()=>submit(...first,pin),/Stale/)
  }
})

test('case · permit denial, notice, independent appeal, correction and new decision',()=>{
  const {item,submit,issue}=demo('permit')
  submit('ian','submit')
  const paid=submit('ledger','pay')
  submit('maya','inspect')
  const denial=submit('sol','decide',{outcome:'deny'})
  assert.equal(item.status,'denied')
  assert.deepEqual(item.effects.map(x=>x.kind),['decision-notice'])
  issue('eli',{type:'case.effect',effectId:denial.effectId,outcome:'confirm'})
  assert.throws(()=>submit('ian','submit'),/disposition/)
  assert.throws(()=>issue('ledger',{type:'case.appeal'}),/participant/)
  issue('ian',{type:'case.appeal'})
  assert.equal(item.status,'appealed')
  assert.equal(permissions(item,who('maya'),at(1)).resolve,false)
  assert.throws(()=>issue('maya',{type:'case.resolve',outcome:'reopen'}),/independent/)
  issue('ada',{type:'case.resolve',outcome:'reopen'})
  assert.throws(()=>submit('sol','decide'),/Revise/)
  const update=submit('ian','submit')
  assert.deepEqual(update.invalidated,['inspect','submit'])
  assert.equal(item.facts.pay.id,paid.id)
  assert.equal(item.effects[0].status,'confirmed')
  submit('maya','inspect')
  submit('sol','decide')
  assert.equal(item.status,'completed')
  assert.equal(item.effects.length,2)
  assert.equal(item.history.find(e=>e.id===denial.id)!.outcome,'deny')
})

test('case · return for correction requires revised evidence',()=>{
  const {item,submit}=demo('permit')
  submit('ian','submit')
  submit('maya','inspect',{outcome:'return'})
  assert.equal(item.status,'returned')
  assert.throws(()=>submit('maya','inspect'),/Revise/)
  submit('ian','submit')
  submit('maya','inspect')
  assert.equal(item.status,'open')
})

test('case · expires supporting evidence on read and prevents dispatch',()=>{
  const {item,submit,issue,env}=demo()
  submit('atlas','implement')
  submit('sage','review',{validUntil:at(2)})
  submit('forge','test')
  const approval=submit('ian','authorize')
  assert.equal(project(item,at(1)).status,'completed')
  assert.equal(project(item,at(2)).status,'open')
  assert.equal(project(item,at(2)).effects[0].status,'cancelled')
  env.now=at(2)
  assert.throws(()=>issue('sol',{type:'case.effect',effectId:approval.id,outcome:'confirm'}))
  const next=submit('sage','review')
  assert.deepEqual(next.invalidated,['authorize','review'])
  assert.equal(item.effects[0].status,'cancelled')
})

test('case · an uncertain delivery cannot silently be reissued after correction',()=>{
  const {item,submit,issue}=demo('purchase')
  submit('ian','quote')
  submit('atlas','forecast')
  submit('ledger','reconcile')
  const approval=submit('eli','approve')
  const effect={type:'case.effect',effectId:approval.effectId}
  assert.throws(()=>issue('eli',{...effect,outcome:'uncertain'}))
  issue('sol',{...effect,outcome:'uncertain'})
  submit('ian','quote')
  assert.equal(item.effects[0].status,'reconciliation')
  submit('atlas','forecast')
  submit('ledger','reconcile')
  assert.throws(()=>submit('eli','approve'),/Reconcile/)
  issue('sol',{...effect,outcome:'cancel'})
  submit('eli','approve')
  assert.equal(item.effects.length,2)
  assert.equal(item.effects[0].receipts.length,2)
  assert.throws(()=>issue('sol',{...effect,outcome:'confirm'}))
})

test('case · a confirmed dispatch cannot be silently replaced by a new disposition',()=>{
  const {item,submit,issue,steps}=demo()
  submit('atlas','implement')
  submit('sage','review')
  submit('forge','test')
  const approval=submit('ian','authorize')
  issue('eli',{type:'case.effect',effectId:approval.id,outcome:'confirm'})
  assert.equal(steps('ian').find(a=>a.id==='authorize')!.eligible,false)
  assert.throws(()=>submit('ian','authorize',{outcome:'deny'}),/confirmed effect/)
  assert.equal(item.effects[0].status,'confirmed')
  submit('sage','review')
  assert.equal(item.effects[0].status,'reconciliation')
})
