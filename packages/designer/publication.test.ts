import assert from 'node:assert/strict'
import {test} from 'bun:test'
import {hash} from '../kernel/index.ts'
import {initial,apply} from './index.ts'
import procedure from '../../examples/process-change.json' with {type:'json'}
const record={profile:'process/1',object:'notes-delivery',objective:'Keep a personal note',actions:[
  {id:'record',role:'member',kind:'person',evidence:['note'],requires:[] as string[],independentOf:[] as string[]}]}
function setup(managed=true){
  const state=initial([procedure])
  const people=['a','b','c'].map(id=>({id,kind:'person',controller:id,roles:['designer','reviewer','publisher','member',...(id==='a'?['owner']:[])]}))
  if(managed)state.selfManagedOwner='a'
  const actors=[...people,{id:'internal:revision',kind:'agent',roles:['designer'],controller:'internal:revision'},
    {id:'internal:compiler',kind:'system',roles:['compiler','runner','registry'],controller:'internal:compiler'}]
  let seq=0
  const step=(command:string,body={},id='a',branch='draft')=>{
    const d=state.drafts.find(r=>r.id===branch)
    apply(state,{type:'design.'+command,draftId:branch,revision:d?.revision,packet:d?.packet,...body},{
      id:'r'+(++seq),hash,actor:people.find(a=>a.id===id)!,actors,policy:'policy',now:'2026-12-14T20:00:00Z',
      assurance:{floor:'standard',version:1,pins:[],revoked:[]}})
  }
  return {step,state}
}
const begin={process:record.object,definition:record,firstParty:true}
const review={decision:'accept',note:'Inspected every step'}
test('A26 · only opted-in founder can self-publish reversible internal notes with disclosure',()=>{
  assert.throws(()=>setup(false).step('draft',begin),/owner/)
  const {step,state}=setup()
  step('draft',begin)
  step('simulate')
  assert.throws(()=>step('review',review,'b'),/owner/)
  step('review',review)
  step('approve')
  step('activate')
  assert.ok(state.drafts[0].history.every(r=>r.assurance==='first-party'))
  assert.equal(state.releases[0].firstParty,true)
  assert.throws(()=>step('draft',{...begin,firstParty:false},'a','other'),/mode/)
})
test('A26 · unknown capability, privilege, approval downgrade and indirect effects fail closed',()=>{
  for(const field of [{role:'owner'},{effect:'mail'},{kind:'agent'},{triggers:['purchase']},{evidence:['credit-score']}]){
    const {step}=setup()
    step('draft',begin)
    const definition=structuredClone(record)
    definition.actions.push({...record.actions[0],id:'follow-up',requires:['record'],...field})
    assert.throws(()=>step('save',{definition,reason:'add step'}))
  }
  assert.throws(()=>setup().step('draft',{process:'process-change',firstParty:true}))
  const {step}=setup()
  step('draft',{...begin,firstParty:false})
  assert.throws(()=>step('draft',begin,'a','other'),/mode/)
})
test('A15 · successor G invalidates a signed pending proposal and still uses independent approval',()=>{
  const {step,state}=setup(false)
  step('draft',{...begin,firstParty:false})
  step('simulate')
  step('review',review,'b')
  step('approve',{},'c')
  const g=(command:string,body:object,actor:string)=>step(command,body,actor,'amend')
  const definition=structuredClone(procedure)
  definition.actions.find(a=>a.id==='approve')!.independentOf.push('review')
  g('draft',{process:'process-change',definition},'a')
  g('simulate',{},'a')
  g('review',review,'b')
  assert.throws(()=>g('approve',{},'a'))
  g('approve',{},'c')
  g('activate',{},'c')
  assert.throws(()=>step('activate',{},'c'),/Policy changed/)
  assert.equal(state.releases.length,1)
})
