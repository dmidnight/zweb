import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {create, execute, hash, keypair, seed, verify, view} from './index.ts'

const now='2026-12-14T16:00:00.000Z'

function session(init=create,options={}) {
  const key=keypair()
  let current=init(key,{now,...options})
  function send(actorId:string,type:string,fields:Record<string,unknown>={}) {
    current=execute(current,key,{actorId,cmd:{type,...fields},head:current.head,id:'req-'+current.events.length})
    return current.state
  }
  function enact(proposal:{id:string,kind:'transfer',title:string,role:string,from:string,to:string},voters=['ian','maya']) {
    const g=send('ian','gov.propose',proposal).governance
    const packet={id:proposal.id,digest:g.proposals[0].digest}
    for(const voter of voters) send(voter,'gov.vote',{...packet,choice:'yes'})
    if(proposal.kind==='transfer') send(proposal.to,'gov.accept',packet)
    send('ada','gov.activate',packet)
  }
  return {key,pin:hash(key.publicKey),book:()=>current,send,enact}
}

test('kernel · outstanding requests are fenced by head, retries bind actor and command',()=>{
  const {book,key,pin,send}=session()
  const original=book()
  const req={id:'req-1',actorId:'ian',head:original.head,cmd:{type:'session.advance',hours:2}}
  send('ian','session.advance',{hours:2})
  send('ada','session.advance',{hours:1})
  assert.equal(execute(book(),key,{...req,cmd:{hours:2,type:'session.advance'}}),book())
  assert.throws(()=>execute(book(),key,{...req,actorId:'ada'}),/ID conflict/)
  assert.throws(()=>execute(book(),key,{...req,cmd:{...req.cmd,hours:3}}),/ID conflict/)
  assert.throws(()=>execute(book(),key,{...req,id:'parallel'}),{code:'stale'})
  assert.equal(original.state.now,now)
  assert.equal(book().state.now,'2026-12-14T19:00:00.000Z')
  assert.deepEqual(verify(book(),pin),{valid:true,count:3,head:book().head})
})

test('kernel · an unformed realm blocks operational engines until every founder agrees',()=>{
  const {book,pin,send}=session(create,{formed:false})
  const packet={digest:book().state.governance.formation.digest}
  for(const actor of ['ian','sol']) send(actor,'gov.consent',packet)
  assert.throws(()=>send('ian','gov.constitute',packet))
  const before=structuredClone(book())
  for(const prefix of ['case','work','design','exchange','adopt','resource']) {
    assert.throws(()=>send('ian',prefix+'.open'),/Ratify/)
  }
  assert.deepEqual(book(),before)
  send('maya','gov.consent',packet)
  send('ian','gov.constitute',packet)
  send('ian','case.open',{caseId:'permit-1',title:'Garden access',process:'permit'})
  assert.equal(book().state.cases.items.length,1)
  assert.ok(verify(book(),pin).valid)
})

test('kernel · the same transferred office governs open cases and treasury requests',()=>{
  const {book,pin,send,enact}=session(seed)
  const quote={caseId:'PO-082',action:'quote',revision:3,evidence:'Revised costs'}
  const order={accountId:'treasury',recipient:'atlas',purpose:'Review',maximum:1000,evidence:'PO-082'}
  enact({id:'move',kind:'transfer',title:'Buyer succession',role:'buyer',from:'ian',to:'eli'},['maya','sol'])
  const before=structuredClone(book())
  assert.throws(()=>send('ian','case.act',quote),/buyer/)
  assert.throws(()=>send('ian','resource.request',order),/buyer/)
  assert.deepEqual(book(),before)
  assert.ok(view(book(),'ian').actor.roles.includes('owner'))
  send('eli','case.act',quote)
  send('eli','resource.request',order)
  const item=book().state.cases.items.find((c:{id:string})=>c.id===quote.caseId)
  assert.ok(item)
  assert.equal(item.facts.quote.actor,'eli')
  assert.equal(item.facts.forecast,undefined)
  assert.ok(item.history.some((e:{action:string,actor:string})=>e.action==='quote'&&e.actor==='ian'))
  assert.equal(book().state.resources.orders[0].actor,'eli')
  assert.ok(verify(book(),pin).valid)
})

test('kernel · a charter amendment fences signed drafts and reserved disbursements',()=>{
  const {book,pin,send}=session()
  const draftId='permit-update'
  send('atlas','design.draft',{draftId,process:'permit'})
  const draft=()=>book().state.designer.drafts[0]
  const step=(who:string,action:string,fields:Record<string,unknown>={})=>send(who,'design.'+action,
    {draftId,revision:draft().revision,packet:draft().packet,...fields})
  step('atlas','simulate')
  step('maya','review',{decision:'accept',note:'Simulation checked'})
  step('ada','approve')
  // Let the waiting period elapse before reserving funds so that the
  // statement is still fresh at activation and only the policy has changed.
  const proposal=send('ian','gov.propose',{id:'amend',kind:'paired',delayHours:48,title:'Higher threshold',
    charter:{...book().state.governance.charter,threshold:100}}).governance.proposals[0]
  const packet={id:proposal.id,digest:proposal.digest}
  for(const voter of ['ian','maya','eli','june'])send(voter,'gov.vote',{...packet,choice:'yes'})
  send('ian','session.advance',{hours:24})
  const accountId='treasury'
  send('ian','resource.request',{accountId,recipient:'atlas',purpose:'Review',maximum:1000,evidence:'permit'})
  send('ledger','resource.observe',{accountId,sequence:1,amount:2500000,evidence:'statement'})
  const order=book().state.resources.orders[0]
  const state=send('eli','resource.approve',{accountId,orderId:order.id,digest:order.digest})
  const approval=state.resources.orders[0].approval
  assert.ok(approval)
  const digest=approval.digest
  send('ada','gov.activate',packet)
  assert.equal(book().state.governance.version,2)
  assert.throws(()=>step('ada','activate'),/Policy changed/)
  assert.throws(()=>send('sol','resource.dispatch',{accountId,orderId:order.id,digest}),/changed/)
  assert.equal(book().state.resources.accounts[0].held,1000)
  assert.equal(book().state.designer.releases.length,0)
  send('ian','resource.cancel',{accountId,orderId:order.id})
  assert.equal(book().state.resources.accounts[0].held,0)
  assert.ok(verify(book(),pin).valid)
})

test('kernel · a pinned signer and receipt detect substitutions, rollback and altered history',()=>{
  const {book,pin,send,key}=session()
  const genesis=book()
  send('ian','session.advance',{hours:2})
  send('maya','session.advance',{hours:1})
  const receipt=book().head
  assert.ok(verify(book(),pin,receipt).valid)
  assert.ok(verify(genesis,pin).valid)
  assert.equal(verify(genesis,pin,receipt).valid,false)
  assert.equal(verify(create(key,{now}),pin,receipt).valid,false)
  assert.equal(verify(book(),hash(keypair().publicKey),receipt).valid,false)
  const mutations:((b:ReturnType<typeof book>)=>void)[]=[
    b=>b.events[1].body.command.hours=3,
    b=>b.events[1].body.actor='forge',
    b=>b.events[1].signature=b.events[0].signature,
    b=>b.events.splice(1,1),
    b=>b.seal=genesis.seal,
    b=>b.state.governance.formed=false,
    b=>b.realm='foreign'
  ]
  for(const mutate of mutations){
    const clone=structuredClone(book())
    mutate(clone)
    assert.equal(verify(clone,pin,receipt).valid,false)
  }
})

test('kernel · signing a fresh command cannot legitimize an altered snapshot',()=>{
  const {book,key,pin,send}=session()
  send('ian','session.advance',{hours:1})
  const altered=structuredClone(book())
  altered.state.governance.name='Unapproved name'
  assert.equal(verify(altered,pin).valid,false)
  const next={head:altered.head,id:'new',actorId:'maya',cmd:{type:'session.advance',hours:1}}
  assert.throws(()=>execute(altered,key,next))
  assert.ok(verify(execute(book(),key,next),pin).valid)
})
