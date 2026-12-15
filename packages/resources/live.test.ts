import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {hash} from '../kernel/index.ts'
import {init,apply,afterApply,blocked} from './live.ts'
import {frozen} from './index.ts'

function fixture(){
 const actors=['owner','oracle','second','custodian','buyer','director','reconciler','alternate','recipient'].map(id=>({
    id,controller:id,roles:[id==='alternate'?'custodian':id==='second'?'oracle':id],kind:'person'
 }))
 const state={governance:{actors,inquiries:[],epochs:{}}}
 init(state)
 assert.deepEqual(state.resources.accounts,[])
 const t=Date.parse('2026-12-15T00:00Z')
 const now=(n:number)=>new Date(t+n*36e5).toISOString()
 let n=0
 const controls={source:'oracle',second:'second',custodian:'custodian',emergency:'reconciler',hours:2,
  freshness:12,scope:'GPU pool A',freezeRoute:'provider service desk',method:'remove key',evidence:'signed mandate'}
 const send=(who:string,type:string,data:Record<string,unknown>={},h=0,policy='k1')=>{
  const ctx={actor:actors.find(a=>a.id===who)!,actors,now:now(h),hash,id:String(++n),policy}
  apply(state,{type:'resource.'+type,accountId:'1',...data},ctx)
 }
 send('owner','register',{...controls,name:'Compute',unit:'seconds',issued:100,endsAt:now(100)})
 const account=()=>state.resources.accounts[0]
 const order=()=>state.resources.orders[0]
 function reports(sequence=1,same=false){
  send('oracle','observe',{sequence,amount:100,upstream:'a',evidence:'statement 1'})
  send('second','observe',{sequence,amount:100,upstream:same?'a':'b',evidence:'statement 2'})
 }
 const request=()=>send('buyer','request',{recipient:'recipient',purpose:'Render',maximum:60,evidence:'quote'})
 const approve=()=>send('director','approve',{orderId:order().id,digest:order().digest})
 const dispatch=(policy='k1')=>send('custodian','dispatch',{orderId:order().id,digest:order().approval!.digest},1,policy)
 return {actors,account,order,state,reports,request,approve,dispatch,send,controls,now}
}
test('live treasury freezes same-upstream statements, requires new backing and protects concurrent holds',()=>{
 const {send,reports,account,request,approve,dispatch}=fixture()
 reports(1,true)
 assert.ok(frozen(account()))
 assert.throws(request,/review/)
 reports(2)
 send('reconciler','resolve',{incidentId:account().incidents[0].id,evidence:'statement review'})
 request();approve()
 assert.throws(()=>dispatch('k2'),/Stale/)
 assert.equal(account().held,60)
 assert.throws(request,/allocation/)
 assert.equal(account().held,60)
})
test('custodian removed after instruction blocks dispatch until external confirmation while receipt replay stays exact',()=>{
 const {actors,account,state,send,reports,request,approve,dispatch,now,order,controls}=fixture()
 reports();request();approve();dispatch()
 actors.splice(actors.findIndex(a=>a.id==='custodian'),1)
 afterApply(state,{type:'member.remove'},{now:now(1)})
 assert.ok(blocked(account()))
 const receipt={orderId:order().id,kind:'final',amount:50,fee:2,reference:'provider-1',evidence:'independent statement'}
 send('reconciler','receipt',receipt,2)
 send('reconciler','receipt',receipt,3)
 assert.equal(account().consumed,52)
 assert.equal(account().held,0)
 assert.throws(request,/cutovers/)
 const digest=account().mandate!.digest
 send('owner','mandate',{...controls,custodian:'alternate'},4)
 assert.throws(()=>send('reconciler','confirm',{digest,evidence:'provider confirmation'},5),/evidence/)
 send('reconciler','confirm',{digest,evidence:'provider confirmation',escalation:'provider freeze receipt'},5)
 assert.equal(blocked(account()),false)
})
test('no untrusted source, stale mandate, closed window or same-controller selector',()=>{
 const {send,controls,actors,reports,request,approve,dispatch,order}=fixture()
 assert.throws(()=>send('buyer','observe',{amount:100,upstream:'a',evidence:'b',sequence:1}),/oracle/)
 actors[1].controller='owner'
 assert.throws(()=>send('owner','mandate',controls),/separate/)
 actors[1].controller='oracle'
 reports();request();approve()
 send('owner','mandate',controls)
 assert.throws(dispatch,/Stale/)
 assert.throws(()=>send('custodian','dispatch',{orderId:order().id,digest:order().approval!.digest},101),/ended/)
})

test('a renewed period cannot double spend open exposure or reclaim prior unspent holds',()=>{
 const {send,reports,request,approve,dispatch,order,now,account}=fixture()
 reports();request();approve();dispatch()
 send('owner','close')
 const renew=(issued:number)=>send('owner','renew',{issued,endsAt:now(200),evidence:'renewal'})
 assert.throws(()=>renew(1),/backing/)
 reports(2)
 assert.throws(()=>renew(41),/carryover/)
 renew(40)
 send('reconciler','receipt',{orderId:order().id,kind:'final',amount:20,reference:'a',evidence:'provider 1'})
 const {available,held,consumed,issued,retired}=account()
 assert.deepEqual({available,held,consumed,issued,retired},{available:40,held:0,consumed:20,issued:140,retired:80})
})
