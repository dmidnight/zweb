// Private, disposable consent exercise. No RPC endpoint, real wallet, keys or funds.
import assert from 'node:assert/strict'
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {renew,type ConsentMessage} from './renew-lease.ts'
import type {PaymentRequest,Wallet} from '../apps/api/pay-agent.ts'

const bin=join(import.meta.dir,'../crates/authority/target/release')
const binary=join(bin,'zweb-pay')
const dir=mkdtempSync(join(tmpdir(),'zweb-pay-'))
const journal=join(dir,'escrow')
const origin='https://node.invalid', invoice='lease-1'
const receiver='u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0'
const plan={days:1,pool:'ironwood',amount:'3000',confirmations:10,bytes:50000}
const maxFee='15000',transaction='d'.repeat(64)
function run(file:string,...args:string[]){
  const r=Bun.spawnSync([file,...args],{cwd:dir,env:{PATH:'/usr/bin:/bin'},stdin:'ignore',timeout:30000})
  assert(r.success,'Hybrid payment step failed. '+r.stderr.toString())
  return JSON.parse(r.stdout.toString())
}
function save(value:unknown){
  const path=join(dir,crypto.randomUUID()+'.json')
  writeFileSync(path,JSON.stringify(value,(_key,v)=>v && v.constructor===Object?
    Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v),{flag:'wx',mode:0o600})
  return path
}
const key=(name:string)=>join(dir,name+'.key')
const role=(name:string)=>({threshold:1,keys:[run(join(bin,'zweb-authority'),'keygen',key(name))]})
const sign=(name:string,intent:string)=>run(join(bin,'zweb-authority'),'sign',key(name),intent)
const encoded=(value:unknown)=>Buffer.from(JSON.stringify(value)).toString('base64')
try{
  const expires=Math.floor(Date.now()/1000)+3600
  const grant={token:'a'.repeat(43),renewUrl:origin+'/api/lease/renew',cycles:1,expiresAt:new Date(expires*1000).toISOString(),maxFee,plan}
  const policy={network:'test',audience:'wallet',epoch:1,assurance:'HybridConsentOnly',
    approvers:role('owner'),operators:role('operator'),observers:role('observer'),expires,maxFee,
    rule:{type:'lease',provider:origin,plan,cycles:1,totalLimit:'18000'}}
  const initial:string=run(binary,'init',journal,save(policy)).head
  const file=join(journal,'ledger.json'),snapshot=readFileSync(file)
  const target=origin+'/api/lease/pay/'+invoice
  const accepted={network:'zcash:mainnet',asset:'ZEC',scheme:'exact-zec',amount:plan.amount,
    payTo:receiver,maxTimeoutSeconds:900,extra:{lease:plan,dcxNonce:'c'.repeat(64),minHeight:3800000,confirmations:10}}
  const required={x402Version:2,resource:{url:target,description:'DWN storage lease',mimeType:'application/json'},accepts:[accepted]}
  let sends=0,submissions=0,head=initial,event='',corrupt=0,proofs='',intent=''
  const request:PaymentRequest=async(url,o)=>{
    if(url===grant.renewUrl)return Response.json({order:{id:invoice,status:'open',required,expiresAt:new Date(Date.now()+600000).toISOString()}})
    assert.equal(url,target)
    if(!o.headers['PAYMENT-SIGNATURE'])return Response.json(required,{status:402,headers:{'PAYMENT-REQUIRED':encoded(required)}})
    if(++submissions===1)throw Error('lost provider response')
    const now=Date.now(),receipt={invoice,transaction,amount:plan.amount,height:3999999,network:accepted.network,success:true,
      confirmations:10,blockHash:'3'.repeat(64),startsAt:new Date(now).toISOString(),expiresAt:new Date(now+86400000).toISOString(),bytes:50000}
    return Response.json({status:'paid',receipt},{headers:{'PAYMENT-RESPONSE':encoded(receipt)}})
  }
  const controller=(msg:ConsentMessage)=>{
    assert.equal(msg.journal,journal)
    if(msg.action==='head')return {head}
    if(msg.action==='commit'){
      assert.equal(msg.previous,head)
      head=msg.head
      event=msg.event
      return {head}
    }
    assert(!JSON.stringify(msg).includes(grant.token))
    intent=save(msg.intent)
    const owner=sign('owner',intent)
    if(corrupt>=0)owner.signature=owner.signature.slice(0,corrupt)+(owner.signature[corrupt]==='0'?'1':'0')+owner.signature.slice(corrupt+1)
    const approvals={approvers:[owner],operators:[sign('operator',intent)],observers:[]}
    proofs=save(approvals)
    return approvals
  }
  const wallet:Wallet=input=>{
    assert.notEqual(head,initial)
    assert.deepEqual(JSON.parse(readFileSync(intent,'utf8')).body.payload,input)
    sends++
    return {transaction,fee:'14000',pool:'ironwood',orchardOnly:true}
  }
  const options={request,wallet,directory:join(dir,'renew'),hybrid:{binary,journal,controller}}
  for(corrupt of [0,128]){
    await assert.rejects(renew(grant,options),/declined or unavailable/)
    assert.equal(sends,0)
    assert.deepEqual(readFileSync(file),snapshot)
  }
  corrupt=-1
  await assert.rejects(renew(grant,options),/lost provider response/)
  assert.throws(()=>run(binary,'apply',journal,initial,intent,proofs),/checkpoint/)
  const result=await renew(grant,options)
  assert.equal(result.status,'paid')
  assert.equal(sends,1)
  assert.equal(submissions,2)
  assert.equal((await renew(grant,options)).status,'complete')
  const record=run(binary,'prepare',journal,head,'payments.record',save({reservation:event,transaction,
    fee:'14000',serviceUntil:Math.floor(Date.parse(String(result.expiresAt))/1000)}))
  const message=save(record)
  const final=run(binary,'apply',journal,head,message,save({approvers:[],operators:[],observers:[sign('observer',message)]}))
  writeFileSync(file,snapshot)
  assert.throws(()=>run(binary,'prepare',journal,final.head,'payments.revoke',save({})),/checkpoint/)
  console.log('Hybrid renewal verified both signatures, one wallet call, lost response recovery, observer consent and stale restore rejection. Isolated fixtures only.')
}finally{rmSync(dir,{recursive:true,force:true})}
