import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {create,execute,replay,view} from './live.ts'
import {keypair,hash} from './index.ts'
import {verifyExport} from '../../apps/verifier/index.ts'

const founder={id:'u-1',name:'Founder'}
const reviewer={id:'u-2',name:'Reviewer'}
const publisher={id:'u-3',name:'Publisher'}
const proof=(user:typeof founder)=>({type:'web5.approve.v1',userId:user.id,digest:hash(crypto.randomUUID())})
const grant=(roles:string[])=>({roles,tokenHash:hash(crypto.randomUUID())})

function run(){
  const key=keypair()
  let book=create(key,{user:founder,name:'Test workspace',proof:proof(founder)})
  const send=(user:typeof founder,type:string,cmd:Record<string,unknown>={},overrides:{proof?:ReturnType<typeof proof>}={})=>{
    book=execute(book,key,{id:crypto.randomUUID(),head:book.head,user,proof:proof(user),cmd:{...cmd,type},...overrides})
    return book.state
  }
  const invite=(user:typeof founder,roles:string[])=>{
    const data=grant(roles)
    send(founder,'member.invite',{...data,expiresAt:new Date(Date.now()+86400000).toISOString()})
    send(user,'member.join',data)
    return data
  }
  return {get book(){return book},send,invite,pin:hash(key.publicKey)}
}

test('new live workspace starts empty and binds authority to the verified session',()=>{
  const r=run(),s=view(r.book,founder.id)
  assert.deepEqual(s.actors.map((a:{id:string})=>a.id),[founder.id])
  assert.deepEqual(s.cases.items,[])
  assert.deepEqual(s.work.missions,[])
  assert.deepEqual(s.definitions.map((d:{object:string})=>d.object),['process-change'])
  assert.throws(()=>view(r.book,reviewer.id),/Membership/)
  for(const type of ['session.select','session.advance','exchange.issue']){
    assert.throws(()=>r.send(founder,type),/Unsupported/)
  }
  assert.throws(()=>r.send(founder,'resource.reserve',{}),/Select an account/)
  assert.throws(()=>r.send(founder,'adopt.prepare',{}))
  assert.throws(()=>r.send(founder,'work.create',{},{proof:proof(reviewer)}),/approval/)
  assert.throws(()=>r.send(reviewer,'member.join',grant(['member'])),/Invitation/)
  const data=r.invite(reviewer,['reviewer'])
  assert.throws(()=>r.send(publisher,'member.join',data),/Invitation/)
  assert.throws(()=>r.send(reviewer,'member.remove',{userId:founder.id}),/Owner/)
  r.send(founder,'work.create',{title:'First project',objective:'Deliver a proposal',metric:'Number accepted',budget:200})
  r.send(founder,'member.remove',{userId:reviewer.id})
  assert.throws(()=>r.send(reviewer,'work.create'),/Membership/)
  assert.equal(replay(r.book,r.pin).valid,true)
  assert.equal(verifyExport(r.book,{fingerprint:r.pin}).integrity,'verified')
})

test('live publication needs three enrolled controllers and creates the first executable process',()=>{
  const r=run()
  r.invite(reviewer,['reviewer'])
  r.invite(publisher,['publisher'])
  const definition={profile:'process/1',object:'request',objective:'Review request',
    actions:[{id:'submit',role:'applicant',kind:'person',requires:[],independentOf:[],evidence:['statement']}]}
  const draftId='request-1'
  r.send(founder,'design.draft',{draftId,definition,process:definition.object})
  const step=(actor:typeof founder,type:string,params:Record<string,unknown>={})=>{
    const {revision,packet}=r.book.state.designer.drafts[0]
    return r.send(actor,'design.'+type,{draftId,revision,packet,...params})
  }
  step(founder,'simulate')
  const decision={decision:'accept',note:'Reviewed scope and obligations.'}
  assert.throws(()=>step(founder,'review',decision),/independent/)
  step(reviewer,'review',decision)
  step(publisher,'approve')
  step(publisher,'activate')
  r.send(founder,'case.open',{process:'request',title:'New submission',caseId:'case-1'})
  r.send(founder,'case.act',{caseId:'case-1',revision:1,action:'submit',evidence:'Submitted report'})
  assert.equal(r.book.state.cases.items[0].status,'completed')
  assert.equal(replay(r.book,r.pin).valid,true)
})

test('live constitutional amendment uses enrolled board members and a separate publisher',()=>{
  const r=run()
  r.invite(reviewer,['board'])
  r.invite(publisher,['publisher'])
  const charter={...r.book.state.governance.charter,mission:'Improve public participation.'}
  const propose=(id:string)=>{
    const s=r.send(founder,'gov.propose',{kind:'amend',title:'Update the mission',id,charter})
    return {id,digest:s.governance.proposals[0].digest}
  }
  const old=propose('draft-1')
  r.send(founder,'gov.vote',{...old,choice:'yes'})
  r.send(founder,'member.remove',{userId:reviewer.id})
  assert.equal(r.book.state.governance.proposals[0].status,'stale')
  r.invite(reviewer,['board'])
  assert.throws(()=>r.send(reviewer,'gov.vote',{...old,choice:'yes'}),/no longer open/)
  const packet=propose('draft-2')
  for(const actor of [founder,reviewer])r.send(actor,'gov.vote',{...packet,choice:'yes'})
  assert.throws(()=>r.send(founder,'gov.activate',packet),/independent/)
  r.send(publisher,'gov.activate',packet)
  assert.equal(r.book.state.governance.version,2)
  assert.equal(replay(r.book,r.pin).valid,true)
})
