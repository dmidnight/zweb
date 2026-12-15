import { readFileSync } from 'node:fs'
import { sign, generateKeyPairSync, type KeyObject } from 'node:crypto'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import { bind, bytes, formation, collective, handover, mayAct } from './continuity.ts'
import type {Context,Charter,Signed} from './continuity.ts'

const k:Charter=JSON.parse(readFileSync('examples/constitution.json','utf8'))
const actors=[...k.founders,...Object.keys(k.bodies.members),k.publisher,
  ...k.vacancy.certifiers,...k.coverage.stewards,...k.coverage.routes,
  ...k.coverage.registries,'monitor','director','registrar','rowan','casey']
const controllers:Record<string,string>={}, keys:Record<string,KeyObject>={}, secrets:Record<string,KeyObject>={}
for(const actor of actors) {
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'})
  keys[actor]=publicKey
  secrets[actor]=privateKey
  controllers[actor]=actor
}
const ctx={k,keys,controllers,now:20,roster:8}
const controlled=(changes:Context["controllers"])=>({...ctx,controllers:{...controllers,...changes}})
function issue(subject:string) {
  return (actor:string,type:string,at=1,fields:Partial<Omit<Signed['message'],'actor'|'type'|'at'|'subject'>>={}):Signed=>{
    const message={subject,actor,type,at,...fields}
    return {message,signature:sign('sha256',bytes(message),secrets[actor])}
  }
}

test('formation · all founders sign the same packet, no late or withdrawn consent',()=>{
  const emit=issue('P1')
  const signed=k.founders.map(id=>emit(id,'consent',2,{expires:25}))
  assert(formation(ctx,'P1',signed))
  assert(!formation(ctx,'P2',signed))
  assert(!formation(ctx,'P1',signed.slice(1)))
  assert(!formation({...ctx,now:25},'P1',signed))
  assert(!formation(ctx,'P1',[...signed,emit('cy','withdraw',15)]))
  signed[0].message.expires=500
  assert(!formation(ctx,'P1',signed))
})

const base={parent:'K1',procedure:'G1',roster:8,author:'ben',open:1,expires:24}
const proposal={...base,action:'amend',candidate:'K2'}
const emit=issue(bind(proposal))
const board=['aria','cy'].map(id=>emit(id,'vote',2,{body:'board',choice:'yes'}))
const members=['dev','flo'].map(id=>emit(id,'vote',2,{body:'members',choice:'yes'}))
const approval=emit('publisher','publish',6)
const evidence=[...board,...members,approval]
test('amendment · both bodies, predecessor rules, independent publisher and exact packet',()=>{
  assert(collective(ctx,proposal,evidence))
  assert(!collective(ctx,proposal,board.concat(approval)))
  assert(!collective(ctx,proposal,board.concat(members)))
  assert(!collective(ctx,{...proposal,candidate:'K3'},evidence))
  assert(!collective({...ctx,roster:9},proposal,evidence))
  assert(!collective({...ctx,k:{...k,constitution:'K2'}},proposal,evidence))
  assert(!collective(controlled({publisher:'ben'}),proposal,evidence))
})
test('oversight · reject unknown or shared controllers, duplicate votes and abstentions',()=>{
  for(const changes of [{aria:'cy'},{dev:'flo'},{cy:undefined}])
    assert(!collective(controlled(changes),proposal,evidence))
  assert(!collective(ctx,proposal,evidence.concat(board[0])))
  const abstain=emit('cy','vote',2,{body:'board',choice:'abstain'})
  assert(!collective(ctx,proposal,[board[0],abstain,...members,approval]))
})
test('quorum loss · unavailability, refusal and outage do not certify structural vacancy',()=>{
  const p={...base,action:k.vacancy.fallbackPower}
  const sign=issue(bind(p))
  const votes=['dev','flo'].map(id=>sign(id,'vote',15,{body:'members',choice:'yes'}))
  const certify=(cause:string)=>['ben','cy'].flatMap(seat=>[
    sign('registrar','term-end',3,{seat}),
    ...k.vacancy.certifiers.map(id=>sign(id,'vacancy',4,{seat,cause,expires:23}))
  ])
  const complete=[...votes,...certify('term-ended')]
  assert(collective(ctx,p,complete))
  for(const cause of ['outage','refusal','missing-check-in'])
    assert(!collective(ctx,p,votes.concat(certify(cause))))
  assert(!collective({...ctx,availableBoard:1},p,votes))
  assert(!collective(ctx,p,complete.slice(0,-1)))
  assert(!collective(ctx,p,complete.filter(e=>e.message.type!=='term-end')))
  assert(!collective({...ctx,now:23},p,complete))
  assert(!collective(controlled({secretary:'dev'}),p,complete))
  assert(!collective(controlled({secretary:'auditor'}),p,complete))
  assert(!collective(ctx,p,complete.concat(sign('cy','challenge',16))))
  assert(!collective(ctx,{...p,action:'replaceExecutive'},complete))
})

const seat={duty:'sign',holder:'rowan',epoch:4}
const order={...seat,open:0,expires:25,roster:8,reason:'acting',next:'casey',until:40}
const act=issue(bind(order))
const qualify=(sign:ReturnType<typeof issue>)=>[sign('registrar','qualified',16,{expires:24}),
  sign('director','appoint',19),sign('casey','accept',18)]
const receipts=[act('mailbox','delivered',1),act('courier','delivered',2)]
const health=act('monitor','healthy',20,{start:2})
const a=act('steward-a','unavailable',18,{origin:'visit',expires:23})
const b=act('steward-b','unavailable',18,{origin:'representative',expires:23})
const full=[...receipts,health,a,b,...qualify(act)]
const apply=(records:Signed[],c:Context=ctx)=>handover(c,seat,order,records)
test('absence · require delivery, independent findings, healthy time, qualification and appointment',()=>{
  for(const e of full) assert.equal(apply(full.filter(x=>x!==e)),seat)
  assert.equal(apply([], {...ctx,authorized:true,verified:true}),seat)
  assert.equal(apply(full,controlled({'steward-a':'steward-b'})),seat)
  assert.equal(apply(full,controlled({'steward-b':'casey'})),seat)
  assert.equal(apply(full.filter(e=>e!==b).concat(
    act('steward-b','unavailable',18,{origin:'visit',expires:23}))),seat)
  assert.equal(apply(full.concat(act('registrar','approved-leave',1))),seat)
  assert.equal(apply(full,{...ctx,now:23}),seat)
  assert.equal(apply(full.concat(act('rowan','respond',17))),seat)
  assert.equal(apply(full.concat(act('rowan','challenge',19))),seat)
})
test('notice clock · subtract outages once, exclude unknown time and reject premature findings',()=>{
  const outage=(start:number,end:number)=>act('monitor','outage',end,{start})
  assert.equal(apply(full.concat(outage(4,7))),seat)
  assert.equal(apply(full.concat(outage(4,6),outage(4,6))).holder,'casey')
  assert.equal(apply(full.filter(e=>e!==health).concat(
    act('monitor','healthy',18,{start:5}))),seat)
})
test('public service · cover signing only, fence old grants, expire and return with new authority',()=>{
  const acting=apply(full)
  const review={...seat,duty:'review'}
  assert(mayAct(review,review,20))
  assert(!mayAct(acting,review,20))
  assert(!mayAct(acting,seat,20))
  assert(mayAct(acting,acting,39))
  assert(!mayAct(acting,acting,40))
  assert.equal(handover(ctx,acting,order,full),acting)
  const back={...order,epoch:5,reason:'return',holder:'casey',next:'rowan'}
  const sign=issue(bind(back))
  const returnLog=[sign('rowan','accept',17),sign('director','appoint',19),
    sign('registrar','qualified',16,{expires:24})]
  assert.equal(handover(ctx,acting,back,returnLog.concat(sign('casey','challenge',20))),acting)
  const restored=handover(ctx,acting,back,returnLog)
  assert.deepEqual(restored,{...seat,epoch:6})
  assert(!mayAct(restored,seat,20))
})
test('confirmed death · separate evidence and authority, no automatic successor',()=>{
  const p={...order,reason:'confirmed-death',next:null}
  const sign=issue(bind(p))
  const log=[sign('registry-a','death',2,{origin:'A'}),sign('registry-b','death',3,{origin:'B'}),
    sign('director','appoint',19)]
  assert.equal(handover(ctx,seat,p,full),seat)
  assert.equal(handover(ctx,seat,p,log.slice(1)),seat)
  assert.deepEqual(handover(ctx,seat,p,log),{...seat,holder:null,epoch:5})
})
