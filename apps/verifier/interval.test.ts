import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {keypair} from '../../packages/kernel/index.ts'
import {execFileSync} from 'node:child_process'
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {verifyInterval,intervalRoot} from './interval.ts'
import {fingerprint as hash} from './witness.ts'

function issuer(){
  const {publicKey,sign}=keypair()
  return {key:publicKey,seal:<T,>(body:T)=>({body,signature:sign(body)})}
}
function example({move,operation='revoke',appoint=10,end=50,decisionEnd=20,denied,unknown}:{move?:number,operation?:string,appoint?:number,end?:number,decisionEnd?:number,denied?:string,unknown?:number}={}){
  const authority=issuer(),witness=issuer(),status=issuer()
  const scope={realm:'alpha',seat:'clerk',duty:'review',unit:'district1',policy:hash('policy1')}
  const binding={appointment:'appointment01',actor:'clerk1',epoch:1,generation:0}
  const query={scope,binding,index:20,action:hash('approve permit 12')}
  const receipts=[],context=hash(scope),size=22,cutoff={earliest:22,latest:22}
  let previous=null
  for(let index=0;index<size;index++){
    const events=[]
    if(index===appoint)events.push({type:'appoint',binding,start:10,end})
    if(index===move)events.push(operation==='restoreFence'?{type:operation,generation:1}:{type:operation,binding})
    if(index===20)events.push({type:'approve',binding,action:query.action})
    if(index===unknown)events.push({type:'opaque'})
    if(!events.length)events.push({type:'tick'})
    const time={earliest:index,latest:index===20?decisionEnd:index}
    const record=authority.seal({type:'web5.seat.group/1',context,previous,index,time,events})
    receipts.push(record)
    previous=hash(record)
  }
  const root=intervalRoot(scope.realm,receipts)
  const request=hash({query,root,size,cutoff})
  const complete=authority.seal({type:'web5.seat.coverage/1',context,start:0,size,root,through:cutoff.latest})
  const checkpoint=witness.seal({type:'web5.seat.checkpoint/1',context,authority:hash(authority.key),root,size,through:cutoff.latest})
  const result=(mode:string,at:number)=>status.seal({type:'web5.seat.status/1',mode,at,request,start:0,end:23,status:denied===mode?'revoked':'active'})
  const evidence={complete,checkpoint,receipts,historical:result('historical',20),current:result('current',22)}
  const pins={authority:authority.key,witness:witness.key,status:status.key,query,root,size,cutoff}
  return {evidence,pins,authority,status,witness,verify:()=>verifyInterval(evidence,pins)}
}
test('A22 · missing revocation at 15 is incomplete and a witnessed revocation rejects the approval at 20',()=>{
  const x=example({move:15})
  assert.equal(x.verify().authorityThen,'denied')
  const omitted=x.evidence.receipts.splice(15,1)
  assert.equal(x.verify().exit,2)
  assert.equal(x.verify().authorityThen,'unknown')
  x.evidence.receipts.splice(15,0,...omitted)
  x.evidence.receipts=x.evidence.receipts.filter(r=>[10,20].includes(r.body.index))
  assert.equal(x.verify().exit,2)
})
test('single duty eligibility is computed from pre-group state and distinct cutoff',()=>{
  assert.equal(example().verify().exit,0)
  assert.equal(example({appoint:20}).verify().authorityThen,'denied')
  for(const operation of ['vacate','suspend','restoreFence','revoke']){
    assert.equal(example({move:15,operation}).verify().authorityThen,'denied')
    for(const move of [20,21]){
      const result=example({move,operation}).verify()
      assert.equal(result.authorityThen,'eligible')
      assert.equal(result.authorityNow,'denied')
    }
  }
  assert.equal(example({end:20}).verify().authorityThen,'denied')
  assert.equal(example({end:21,decisionEnd:21}).verify().authorityThen,'unknown')
  assert.equal(example({denied:'historical'}).verify().authorityThen,'denied')
},20000)
test('coverage, service and witness checks fail closed on stale, hidden and contradictory evidence',()=>{
  const a=example()
  Reflect.deleteProperty(a.evidence,'current')
  assert.equal(a.verify().authorityThen,'eligible')
  assert.equal(a.verify().authorityNow,'unknown')
  assert.equal(a.verify().exit,2)
  Reflect.deleteProperty(a.evidence,'complete')
  assert.equal(a.verify().authorityThen,'unknown')
  const b=example()
  b.evidence.current=b.status.seal({...b.evidence.current.body,end:22})
  assert.equal(b.verify().exit,2)
  b.evidence.complete=b.authority.seal({...b.evidence.complete.body,start:1})
  assert.equal(b.verify().exit,2)
  const c=example()
  c.evidence.receipts[15].body.events[0].type='revoke'
  assert.equal(c.verify().exit,1)
  const d=example()
  d.pins.status=d.pins.authority
  assert.equal(d.verify().exit,3)
  const malformed=example()
  malformed.evidence.current.signature+='='
  assert.equal(malformed.verify().exit,1)
  Object.assign(malformed.pins.status,{priv:'rejected'})
  assert.equal(malformed.verify().exit,3)
  const e=example()
  e.evidence.historical=e.evidence.current
  assert.equal(e.verify().exit,1)
  const f=example()
  f.pins.query.scope.realm='elsewhere'
  assert.equal(f.verify().exit,1)
  assert.equal(example({unknown:16}).verify().exit,2)
  const g=example()
  g.evidence.checkpoint=g.witness.seal({...g.evidence.checkpoint.body,through:21})
  assert.equal(g.verify().exit,2)
},20000)
test('offline interval CLI distinguishes insufficient history from contradiction',()=>{
  const dir=mkdtempSync(join(tmpdir(),'web5-interval-'))
  try{
  const run=({evidence,pins}:ReturnType<typeof example>)=>{
    const file=join(dir,'input.json'),trust=join(dir,'pins.json')
    writeFileSync(file,JSON.stringify(evidence))
    writeFileSync(trust,JSON.stringify(pins))
    return execFileSync(process.execPath,[import.meta.dir+'/interval.ts',file,trust],{encoding:'utf8'})
  }
  const x=example()
  assert.equal(JSON.parse(run(x)).authorityThen,'eligible')
  x.evidence.receipts.pop()
  assert.throws(()=>run(x),{status:2})
  assert.throws(()=>run(example({move:15})),{status:1})
  }finally{rmSync(dir,{force:true,recursive:true})}
})
