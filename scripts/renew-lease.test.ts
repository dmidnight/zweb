import {test,afterEach} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import type {PaymentRequest,PaymentIntent} from '../apps/api/pay-agent.ts'
import {renew} from './renew-lease.ts'

const dirs:string[]=[]
afterEach(()=>{for(const dir of dirs.splice(0))rmSync(dir,{recursive:true,force:true})})
const receivers=[
'u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0',
'u1nztelxna9h7w0vtpd2xjhxt4lpu8s9cmdl8n8vcr7actf2ny45nd07cy8cyuhuvw3axcp545y0ktq9cezuzx84jyhex8dk4tdvwhu4dl']
const encode=(v:unknown)=>Buffer.from(JSON.stringify(v)).toString('base64')
const day=86400000
function scenario(){
  let clock=Date.now(),index=0
  const directory=mkdtempSync(join(tmpdir(),'zweb-renew-'))
  dirs.push(directory)
  const origin='https://node.invalid'
  const iso=(offset:number)=>new Date(clock+offset).toISOString()
  const plan={amount:'3000',bytes:50000,days:1,pool:'ironwood',confirmations:10}
  const grant={plan,token:'e'.repeat(43),renewUrl:origin+'/api/lease/renew',cycles:2,maxFee:'15000',expiresAt:iso(day*3)}
  const state={sends:0,requests:0,pending:false,offline:false,wrongPrice:false,badReceipt:false,ambiguous:false,revoked:false,extra:{},quoteSwap:false,wrongService:false,blockHash:'3'.repeat(64)}
  const tx=()=>String(index+1).repeat(64)
  const request:PaymentRequest=(url,o)=>{
    state.requests++
    assert.equal(o.headers.Authorization,'Bearer '+grant.token)
    assert.equal(o.redirect,'error')
    if(state.revoked)return new Response(null,{status:403})
    const id='order-'+index
    const target=origin+'/api/lease/pay/'+id
    const accepted={network:'zcash:mainnet',asset:'ZEC',scheme:'exact-zec',amount:state.wrongPrice?'3100':'3000',
      payTo:receivers[index],maxTimeoutSeconds:900,extra:{lease:plan,dcxNonce:'9'.repeat(64),minHeight:3800000,confirmations:10,...state.extra}}
    const required={x402Version:2,resource:{url:target,description:state.wrongService?'Other service':'DWN storage lease',mimeType:'application/json'},accepts:[accepted]}
    if(url===grant.renewUrl)return Response.json({order:{id,status:'open',required,expiresAt:iso(900000)}})
    assert.equal(url,target)
    const sig=o.headers['PAYMENT-SIGNATURE']
    if(!sig&&state.quoteSwap)accepted.payTo=receivers[1]
    if(!sig)return Response.json(required,{status:402,headers:{'PAYMENT-REQUIRED':encode(required)}})
    assert.deepEqual(JSON.parse(Buffer.from(sig,'base64').toString()),{x402Version:2,accepted,resource:required.resource,payload:{transaction:tx()}})
    if(state.offline)throw Error('response lost')
    if(state.pending)return Response.json({status:'pending'},{status:202})
    const receipt={invoice:id,transaction:tx(),amount:'3000',height:3900000,network:'zcash:mainnet',success:true,
      confirmations:10,blockHash:state.blockHash,startsAt:iso(0),expiresAt:iso(day),bytes:state.badReceipt?500:50000}
    return Response.json({status:'paid',receipt},{headers:{'PAYMENT-RESPONSE':encode(receipt)}})
  }
  const wallet=(intent:PaymentIntent)=>{
    state.sends++
    assert.equal(intent.payTo,receivers[index])
    assert.equal(intent.orchardOnly,true)
    assert.equal(intent.maxFee,grant.maxFee)
    if(state.ambiguous)throw Error('wallet timed out')
    return {transaction:tx(),fee:'10000',pool:'ironwood',orchardOnly:true}
  }
  const options={now:()=>clock,directory,request,wallet}
  return {run:()=>renew(grant,options),recover:()=>renew(grant,{...options,wallet:undefined,reconcile:tx()}),
    grant,state,options,next:()=>{clock+=day;index++}}
}
test('lost response, pending, invalid receipt and bounded repeated settlement',async()=>{
  const {run,state,next}=scenario()
  state.offline=true
  await assert.rejects(run())
  state.offline=false
  state.pending=true
  assert.equal((await run()).status,'pending')
  state.pending=false
  state.badReceipt=true
  await assert.rejects(run())
  state.badReceipt=false
  assert.equal((await run()).status,'paid')
  assert.equal((await run()).status,'waiting')
  assert.equal(state.sends,1)
  next()
  assert.equal((await run()).status,'paid')
  next()
  assert.equal((await run()).status,'complete')
  assert.equal(state.sends,2)
})
test('concurrent ticks reserve a cycle only once and fail closed on uncertain broadcast',async()=>{
  const {state,run,recover}=scenario()
  state.ambiguous=true
  const outcomes=await Promise.allSettled([run(),run()])
  assert.ok(outcomes.every(o=>o.status==='rejected'))
  await assert.rejects(run())
  assert.equal((await recover()).status,'paid')
  assert.equal(state.sends,1)
})
test('revoked, repriced, unsupported and changed policies do not spend',async()=>{
  const {grant,run,state}=scenario()
  grant.plan.pool='tachyon'
  await assert.rejects(run())
  assert.equal(state.requests,0)
  grant.plan.pool='ironwood'
  state.revoked=true
  await assert.rejects(run())
  state.revoked=false
  state.wrongPrice=true
  await assert.rejects(run())
  grant.cycles=3
  await assert.rejects(run())
  assert.equal(state.sends,0)
})

test('foreground renewal loop handles pending and successive terms, stops on uncertainty',async()=>{
  const {schedule}=await import('./renew-lease.ts')
  const states=['pending','paid','waiting','paid','complete']
  const delays:number[]=[]
  await schedule(async()=>({status:states.shift()!}),async ms=>delays.push(ms))
  assert.deepEqual(delays,[120000,900000,900000,900000])
  assert.equal(states.length,0)
  await assert.rejects(schedule(async()=>{throw Error('ambiguous')},async()=>assert.fail()),/ambiguous/)
})

test('refuse unknown grant constraints, changed service, receiver and inconsistent extensions before spending',async()=>{
  const {grant,state,run}=scenario()
  Object.assign(grant,{minimumRemainingDays:1})
  await assert.rejects(run(),/Unknown grant terms/)
  assert.equal(state.requests,0)
  Reflect.deleteProperty(grant,'minimumRemainingDays')
  state.wrongService=true
  await assert.rejects(run(),/Unsupported lease challenge/)
  state.wrongService=false
  state.extra={pool:'other'}
  await assert.rejects(run(),/Unsupported lease challenge/)
  state.extra={}
  state.quoteSwap=true
  await assert.rejects(run(),/Invoice changed/)
  assert.equal(state.sends,0)
})

test('concurrent recovery refuses a conflicting second settlement without sending again',async()=>{
  const {state,run,grant,options}=scenario()
  state.offline=true
  await assert.rejects(run())
  state.offline=false
  const concurrent=renew(grant,{...options,request:async(url,o)=>{
    const first=await options.request(url,o)
    state.blockHash='4'.repeat(64)
    assert.equal((await run()).status,'paid')
    return first
  }})
  await assert.rejects(concurrent,/Conflicting settlement receipt/)
  assert.equal((await run()).status,'waiting')
  assert.equal(state.sends,1)
})

test('a missing hybrid checkpoint, stripped mode or substituted journal cannot reach the wallet',async()=>{
  const {options,state,grant,run}=scenario()
  const hybrid={binary:'/missing/zweb-pay',journal:'/trusted/journal',controller:()=>({head:'wrong'})}
  await assert.rejects(renew(grant,{...options,hybrid}),/checkpoint required/)
  await assert.rejects(run(),/consent mode changed/)
  await assert.rejects(renew(grant,{...options,hybrid:{...hybrid,journal:'/other'}}),/consent mode changed/)
  await assert.rejects(renew(grant,{...options,hybrid:{...hybrid,controller:()=>({head:'a'.repeat(96)})}}),/declined or unavailable/)
  assert.equal(state.sends,0)
})
