import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {init,preview,apply,inspect,exportCommand} from './migration.ts'
import {initial,compile} from './index.ts'
import {hash,keypair} from '../kernel/index.ts'
import * as cases from '../cases/index.ts'
import procedure from '../../examples/process-change.json' with {type:'json'}

const now='2026-12-15T00:00:00.000Z'
const author={id:'designer',controller:'one',kind:'person',roles:['designer','member','publisher']}
const publisher={id:'publisher',controller:'two',kind:'person',roles:['publisher']}
const actors=[author,publisher,{id:'internal:revision',controller:'automated',kind:'agent',roles:['designer']}]
const action=(id:string,requires:string[]=[])=>({kind:'person',role:'member',id,requires,independentOf:[],evidence:['memo']})
const source=compile({profile:'process/1',object:'translation',objective:'Publish a reviewed translation',actions:[action('translate'),action('compare',['translate']),action('approve',['compare'])]})
function setup(){
  const state={designer:initial([procedure,source]),cases:cases.initial(),resources:{orders:[{id:'order',held:500,status:'held'}]},work:{missions:[{id:'mission',reserved:50}]}}
  init(state)
  let n=0
  function context(actor=author){return {id:'command'+(++n),actor,actors,now,hash,policy:'current',definitions:state.designer.definitions}}
  for(const caseId of ['a','b','c']){
    cases.apply(state.cases,{type:'case.open',caseId,process:'translation',title:'Translation'}, {...context(),definitions:state.designer.definitions.map(x=>({...x}))})
  }
  return {state,context}
}

test('batch preview, independent consent, checkpoint recovery, reservation fence and stale row reconciliation',()=>{
  const {state,context}=setup()
  for(const caseId of ['a','b','c']){
    cases.apply(state.cases,{type:'case.act',caseId,revision:1,action:'translate',evidence:'Original'},context())
    cases.apply(state.cases,{type:'case.act',caseId,revision:2,action:'compare',evidence:'Checked'},context())
  }
  state.cases.items[2].effects.push({id:'sent',source:'checked',action:'compare',kind:'notice',status:'dispatched',actor:author.id,controller:author.controller,at:now,receipts:[]})
  const target=structuredClone(source)
  target.actions[1].evidence=['new-review']
  state.designer.definitions[1]=target
  const plan=preview(state,target.object,now)
  assert.deepEqual(plan.rows[0].retained,['translate'])
  assert.deepEqual(plan.rows[0].invalidated,['compare'])
  assert.match(plan.rows[2].blocked!,/effects/)
  apply(state,{type:'migration.plan',process:target.object,preview:hash(plan)},context())
  const b=state.migrations.batches[0]
  const approval={type:'migration.approve',batch:b.id,digest:b.digest}
  assert.throws(()=>apply(state,approval,context()),/independent/)
  apply(state,approval,context(publisher))
  const next={...approval,type:'migration.next',checkpoint:0}
  apply(state,next,context(publisher))
  const restored:typeof state=JSON.parse(JSON.stringify(state))
  const [a,b2]=restored.cases.items
  assert.equal(a.lock,hash(target))
  const last=a.history.at(-1)
  assert.ok(last && 'from' in last)
  assert.equal(last.from,hash(source))
  assert.deepEqual(Object.keys(a.facts),['translate'])
  assert.equal(b2.lock,hash(source))
  assert.throws(()=>apply(restored,next,context(publisher)),/checkpoint/)
  restored.resources.orders[0].held=300
  assert.throws(()=>apply(restored,{...next,checkpoint:1},context(publisher)),/reservation/)
  restored.resources.orders[0].held=500
  b2.revision++
  for(const checkpoint of [1,2])apply(restored,{...next,checkpoint},context(publisher))
  assert.equal(restored.migrations.batches[0].status,'finished')
  assert.deepEqual(restored.migrations.batches[0].results.map((x:{status:string})=>x.status),['migrated','skipped','skipped'])
  assert.deepEqual(restored.resources,state.resources)
  assert.deepEqual(restored.work,state.work)
})
test('signed source is pinned, verified and imported only into a fresh change case',()=>{
  const {state,context}=setup()
  const command=exportCommand(state,source.object)
  apply(state,command,context(publisher))
  const key=keypair(),pin=hash(key.publicKey)
  const input={realm:'signed-source',head:hash('previous'),id:'export',cmd:command}
  const body={command,realm:input.realm,id:input.id,previous:input.head,actor:publisher.id,
    proof:{type:'web5.approve.v1',userId:publisher.id,digest:hash(['web5.command.v1','/api/org/command',input])}}
  const file={event:{body,digest:hash(body),signature:key.sign(body)},publicKey:key.publicKey}
  assert.deepEqual(inspect(file,pin,input.realm),command)
  assert.throws(()=>inspect(file,pin,'wrong'),/realm/)
  assert.throws(()=>inspect(file,hash('wrong'),input.realm),/trusted/)
  const wrong=structuredClone(file)
  wrong.event.body.command.definition.objective='Substitute'
  assert.throws(()=>inspect(wrong,pin,input.realm),/signature/)
  const target={designer:initial([procedure])}
  init(target)
  const cmd={type:'migration.import',file,sourceRealm:input.realm,pin,draftId:'branch'}
  apply(target,cmd,context())
  assert.equal(target.designer.drafts[0].stage,'draft')
  assert.equal(target.designer.definitions.length,1)
  assert.throws(()=>apply(target,cmd,context()),/already imported/)
})

test('publish, sign and transfer source between separate live journals without bypassing receiving review',async()=>{
  const {create,execute,replay}=await import('../kernel/live.ts')
  const {pack}=await import('./migration.ts')
  const people=['owner','reviewer','publisher'].map(id=>({id,name:id}))
  function realm(){
    const key=keypair()
    const proof=(user:{id:string},digest:string)=>({userId:user.id,type:'web5.approve.v1',digest})
    let book=create(key,{user:people[0],name:'Customer',proof:proof(people[0],hash('found'))})
    const send=(user:{id:string,name:string},cmd:{type:string,[key:string]:unknown})=>{
      const id=crypto.randomUUID(),head=book.head
      const digest=hash(['web5.command.v1','/api/org/command',{realm:book.realm,id,cmd,head}])
      book=execute(book,key,{id,head,user,cmd,proof:proof(user,digest)})
      return book
    }
    return {get book(){return book},send}
  }
  const a=realm(),b=realm()
  for(const user of people.slice(1)){
    const grant={roles:[user.id],tokenHash:hash(user.id)}
    a.send(people[0],{type:'member.invite',...grant,expiresAt:new Date(Date.now()+3600000).toISOString()})
    a.send(user,{type:'member.join',...grant})
  }
  const draftId='translation'
  a.send(people[0],{type:'design.draft',draftId,process:source.object,definition:source})
  for(const [i,action] of [[0,'simulate'],[1,'review'],[2,'approve'],[2,'activate']] as const){
    const {revision,packet}=a.book.state.designer.drafts[0]
    a.send(people[i],{type:'design.'+action,draftId,revision,packet:packet??null,decision:'accept',note:'Reviewed translation scope'})
  }
  a.send(people[2],exportCommand(a.book.state,'translation'))
  const file=pack(a.book,a.book.events.at(-1)!)
  b.send(people[0],{type:'migration.import',file,pin:hash(file.publicKey),sourceRealm:a.book.realm,draftId})
  assert.equal(b.book.state.designer.drafts[0].stage,'draft')
  assert.equal(b.book.state.designer.definitions.length,1)
  for(const r of [a,b])assert.equal(replay(r.book,hash(r.book.publicKey)).valid,true)
})
