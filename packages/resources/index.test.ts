import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {actors} from '../kernel/actors.ts'
import {initial, apply, frozen} from './index.ts'

function fixture(){
  const state=initial(actors)
  const hash=(v:unknown)=>createHash('sha256').update(JSON.stringify(v)).digest('hex')
  let counter=0
  function send(who:string,action:string,payload:Record<string,unknown>={},overrides:Record<string,unknown>={}) {
    const ctx={id:String(++counter),actor:actors.find(a=>a.id===who)!,actors,hash,
      now:'2026-01-01T00:00:00.000Z',policy:'first',...overrides}
    apply(state,{accountId:'treasury',type:'resource.'+action,...payload},ctx)
  }
  const account=()=>state.accounts[0]
  const order=()=>state.orders[0]
  const request=(maximum=1000)=>send('ian','request',{recipient:'atlas',purpose:'Review',maximum,evidence:'case 2'})
  const observe=(amount=2500000)=>send('ledger','observe',{sequence:account().sequence+1,amount,evidence:'statement'})
  const approve=()=>send('eli','approve',{orderId:order().id,digest:order().digest})
  const dispatch=(options:Record<string,unknown>={},who='sol')=>send(who,'dispatch',{orderId:order().id,digest:order().approval!.digest},options)
  const receipt=(reference:string,amount:number,kind='final',extra={})=>send('eli','receipt',{orderId:order().id,reference,amount,kind,evidence:'confirmation',...extra})
  return {state,send,account,order,request,observe,approve,dispatch,receipt}
}

test('partial settlement, late release and refund conserve closed allocations',()=>{
  const {state,request,observe,approve,dispatch,receipt,send,account}=fixture()
  request();observe();approve();dispatch()
  receipt('A',300,'partial',{fee:5})
  assert.equal(account().held,695)
  send('ian','close')
  receipt('B',100)
  receipt('R',30,'refund',{fill:'A'})
  const {available,held,consumed,retired}=account()
  assert.deepEqual([available,held,consumed,retired],[0,0,375,2500000-375])
  assert.equal(state.accounts[1].available,360000)
  assert.throws(()=>request(),/closed/)
})

test('pending refund posts only against its original fill and duplicate claims are idempotent',()=>{
  const {state,request,observe,approve,dispatch,receipt,account}=fixture()
  request();observe();approve();dispatch()
  receipt('R',75,'refund',{fill:'A'})
  assert.equal(state.receipts[0].status,'pending')
  receipt('A',100)
  assert.equal(state.receipts[0].status,'posted')
  assert.equal(account().consumed,25)
  const settled=structuredClone(state)
  receipt('R',75,'refund',{fill:'A'});receipt('A',100)
  assert.deepEqual(state,settled)
  receipt('R2',26,'refund',{fill:'A'})
  assert.equal(account().consumed,25)
  assert.ok(frozen(account()))
})

test('conflicting receipt freezes new spending until independent review of renewed backing',()=>{
  const {request,observe,approve,dispatch,receipt,account,send}=fixture()
  request();observe();approve();dispatch();receipt('A',100);receipt('A',101)
  assert.equal(account().consumed,100)
  assert.throws(()=>request(),/under review/)
  const payload={incidentId:account().incidents[0].id,evidence:'matched original'}
  assert.throws(()=>send('sol','resolve',payload),/newer/)
  observe()
  assert.throws(()=>send('eli','resolve',payload),/independent/)
  send('sol','resolve',payload)
  assert.ok(!frozen(account()))
})

test('approvals require authorized source and exact digest, dispatch rechecks authority',()=>{
  const {state,request,observe,approve,dispatch,order,send}=fixture()
  assert.throws(()=>request(0.1),/quantity/)
  request()
  assert.throws(approve,/statement/)
  assert.throws(()=>send('forge','observe',{sequence:1,amount:300,evidence:'info'}),/designated/)
  observe()
  assert.throws(()=>send('eli','approve',{orderId:order().id,digest:'wrong'}),/changed/)
  approve()
  const held=structuredClone(state)
  assert.throws(()=>dispatch({},'ian'),/independent/)
  assert.throws(()=>dispatch({policy:'second'}),/changed/)
  assert.throws(()=>dispatch({now:'2026-01-02T00:00:00.000Z'}),/statement/)
  assert.deepEqual(state,held)
  observe()
  assert.throws(()=>dispatch(),/changed/)
  send('ian','cancel',{orderId:order().id})
  assert.equal(state.accounts[0].available,2500000)
})

test('holds and fills share backing and excess settlement remains disputed',()=>{
  const {state,request,observe,approve,dispatch,order,send,account}=fixture()
  request();observe(1100);approve();dispatch()
  const orderId=order().id
  request(101)
  assert.throws(approve,/backing/)
  send('eli','receipt',{orderId,reference:'X',amount:1000,fee:1,kind:'final',evidence:'overage'})
  assert.equal(state.receipts[0].status,'disputed')
  assert.equal(account().held,1000)
  assert.equal(account().consumed,0)
})

test('provider reports require monotone sequence and conflicting duplicates freeze the account',()=>{
  const {send,observe,account}=fixture()
  observe()
  assert.throws(()=>send('ledger','observe',{sequence:3,amount:1,evidence:'statement'}),/sequence/)
  send('ledger','observe',{sequence:1,amount:2500000,evidence:'statement'})
  assert.equal(account().observations.length,1)
  send('ledger','observe',{sequence:1,amount:500,evidence:'statement'})
  assert.ok(frozen(account()))
})
