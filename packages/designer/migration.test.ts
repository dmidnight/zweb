import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {init,preview,apply,inspect,exportCommand} from './migration.ts'
import {initial,compile} from './index.ts'
import {hash,keypair} from '../kernel/index.ts'
import {wallet} from '../../scripts/fixture-wallet.ts'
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
  const signer=wallet('Publisher')
  const body={command,realm:input.realm,id:input.id,previous:input.head,actor:signer.user.id,proof:signer.approve('command',input)}
  const pack=(entry:typeof body)=>({event:{body:entry,digest:hash(entry),signature:key.sign(entry)},publicKey:key.publicKey})
  const file=pack(body)
  assert.deepEqual(inspect(file,pin,input.realm),command)
  assert.equal(command.suite,'ML-DSA-65')
  const stripped=pack({...body,proof:{...body.proof,deviceSignature:''}})
  assert.throws(()=>inspect(stripped,pin,input.realm),/approval/)
  const altered=pack({...body,proof:{...body.proof,nonce:signer.approve('command',input).nonce}})
  assert.throws(()=>inspect(altered,pin,input.realm),/approval/)
  const unknown=pack({...body,command:{...command,suite:'unsupported'}})
  assert.throws(()=>inspect(unknown,pin,input.realm),/suite/)
  const unsafe={...file,publicKey:{...file.publicKey,priv:'unexpected'}}
  assert.throws(()=>inspect(unsafe,hash(unsafe.publicKey),input.realm),/trusted/)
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
  const people=['owner','reviewer','publisher'].map(wallet)
  function realm(){
    const key=keypair()
    const name='Customer'
    let book=create(key,{user:people[0].user,name,proof:people[0].approve('create',{name})})
    const send=(actor:ReturnType<typeof wallet>,cmd:{type:string,[key:string]:unknown})=>{
      const id=crypto.randomUUID(),head=book.head,realm=book.realm
      const proof=cmd.type==='member.invite'?actor.approve('invite',{realm,head,roles:cmd.roles}):
        cmd.type==='member.join'?actor.approve('join',{tokenHash:cmd.tokenHash}):actor.approve('command',{realm,id,cmd,head})
      book=execute(book,key,{id,head,user:actor.user,cmd,proof})
      return book
    }
    return {get book(){return book},send}
  }
  const a=realm(),b=realm()
  for(const user of people.slice(1)){
    const grant={roles:[user.user.name],tokenHash:hash(user.user.id)}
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

// Same inputs and expected digests as backend/src/migration.rs.
test('the ML-DSA source release and first checkpoint match the Rust evaluator',()=>{
  const d=compile({profile:'process/1',object:'translation',objective:'Publish a reviewed translation',actions:[action('draft'),action('check',['draft']),action('accept',['check'])]})
  const next=structuredClone(d)
  next.actions[1].evidence=['review']
  const item={id:'a',definition:d,lock:hash(d),history:[],revision:3,status:'open',effects:[],facts:{draft:{id:'a1',action:'draft',support:[]},check:{id:'a2',action:'check',support:['a1']}}}
  const s={designer:{definitions:[next],releases:[],drafts:[]},cases:{items:[item,{...structuredClone(item),id:'b'}]},resources:{orders:[{id:'order',held:500,status:'held'}]},work:{missions:[{id:'m',reserved:50}]}}
  init(s)
  const actors=[{id:'designer',controller:'first',roles:['designer','publisher'],kind:'person'},{id:'publisher',controller:'second',roles:['publisher'],kind:'person'}]
  const ctx=(id:string,index:number)=>({actor:actors[index],actors,id,now,hash,policy:'constitution'})
  const plan=preview(s,'translation',now)
  assert.equal(hash(plan),'sha256:c3f6c384b003de086376b2eba92d88098dde1cdf7f024a1e454b0ca8d8147996')
  apply(s,{type:'migration.plan',process:'translation',preview:hash(plan)},ctx('plan',0))
  const cmd={type:'migration.approve',batch:'plan',digest:s.migrations.batches[0].digest}
  apply(s,cmd,ctx('approve',1))
  apply(s,{...cmd,type:'migration.next',checkpoint:0},ctx('first',1))
  assert.equal(hash(s),'sha256:e5b4c0dad4025be44fc0aa9ffa9da51f342134d29c344592c88797cfa1219fc3')
})
