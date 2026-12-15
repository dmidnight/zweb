import assert from 'node:assert/strict'
import {setTimeout as sleep} from 'node:timers/promises'
import {randomUUID} from 'node:crypto'
import {hash,signRequest,newSecret,publicKey as signingPublicKey,type Fields,type Ticket,type Wallet,type Send} from './decisive-client.ts'
import type {Book} from '../packages/kernel/index.ts'
import type {LiveState} from '../packages/kernel/live.ts'
type LiveBook=Book<LiveState>
type Request={realm:string,head:string,id:string,cmd:Fields}

export async function race(owner:Wallet,before:LiveBook,cmd:Fields){
  const path='/api/org/command'
  const {realm,head}=before
  async function prepare(inputs:Request[]){
    // Collect challenges first. Their lifetime exceeds the 60s throttle window.
    // Every retry needs a fresh passkey assertion and device signature.
    const pending:Ticket[]=[]
    for(const input of inputs){
      const digest=hash(['web5.command.v1',path,input])
      for(;;){
        try{
          pending.push(await owner.post('/api/auth/approve/options',{digest}))
          break
        }catch(e){
          if(!(e instanceof Error)||!e.message.includes('429'))throw e
          console.log('Waiting for passkey throttle window, collected',pending.length,'challenges')
          await sleep(60050)
        }
      }
    }
    const requests=[]
    for(const [i,ticket] of pending.entries()){
      const {approvalId}=await owner.post('/api/auth/approve/verify',owner.credential('approve',ticket))
      requests.push({...inputs[i],approvalId})
    }
    return requests
  }
  const competing=await prepare(Array.from({length:100},(_,i)=>({realm,head,id:randomUUID(),cmd:{...cmd,evidence:cmd.evidence+' request '+i}})))
  const outcomes=await Promise.allSettled(competing.map(input=>owner.post(path,input)))
  const accepted=outcomes.filter(o=>o.status==='fulfilled')
  assert.equal(accepted.length,1,JSON.stringify([...new Set(outcomes.map(r=>r.status==='rejected'?r.reason?.message:'accepted'))]))
  for(const outcome of outcomes)if(outcome.status==='rejected')assert.match(outcome.reason.message,/409/)
  const {book}:{book:LiveBook}=accepted[0].value
  const {approvalId,...winner}=competing[outcomes.indexOf(accepted[0])]
  const receipt=book.events.at(-1)!
  assert.equal(book.events.length,before.events.length+1)
  assert.equal(receipt.body.id,winner.id)
  assert.equal(receipt.body.previous,head)
  assert.deepEqual(receipt.body.command,winner.cmd)
  const effects=book.state.cases.items[0].effects.filter(e=>e.status==='queued')
  assert.equal(effects.length,1)
  assert.equal(effects[0].source,winner.id)
  assert.equal(book.state.dispatch.outbox.filter(e=>e.status==='queued').length,1)
  assert.deepEqual(before.state.work,book.state.work)
  console.log('Single winner and 99 rejected competitors. Requesting retry approvals.')
  const changed={...winner,head:book.head,cmd:{...winner.cmd,evidence:'Changed after approval'}}
  // Retries are sequential. Request each challenge just in time so approvals
  // never sit behind a full batch of journal replays or a throttle window.
  for(let i=0;i<100;i++){
    const [request]=await prepare([winner])
    const again=await owner.post(path,request)
    assert.deepEqual(again.book,book)
  }
  const [conflict]=await prepare([changed])
  await assert.rejects(owner.post(path,conflict),/409 Request ID conflict/i)
  assert.deepEqual((await owner.post('/api/org/read',{realm})).book,book)
  return {book,race:{contenders:100,conflicts:99,winner:winner.id,head:book.head,retries:100,alteredBytesRejected:true,effect:effects[0].id}}
}

export async function reserveRace({owner,controller,send,read,origin,client}:{owner:Wallet,controller:Wallet,send:Send,read:()=>LiveBook,origin:string,client:typeof import('./decisive-client.ts').client}){
  const secret=newSecret()
  const publicKey=signingPublicKey(secret)
  const actor='machine:'+hash(publicKey).slice(7)
  const provider='acceptance-provider'
  await send(owner,{type:'work.create',title:'Release quality',objective:'Prevent repeat defects',budget:100,metric:'Reopened defects'})
  const missionId=read().state.work.missions[0].id
  await send(owner,{type:'work.propose',missionId,title:'Measure defects',criteria:'Read defect count',role:'developer',cap:70,automation:true})
  await send(owner,{type:'delegate.grant',name:'Quality check',publicKey,roles:['developer'],provider,kind:'agent',controller:controller.id,
    scope:{missionIds:[missionId],caseIds:[],actions:['work.claim','work.renew','work.submit'],maxCost:70},
    expiresAt:new Date(Date.now()+3600000).toISOString()})
  await send(owner,{type:'work.quota',provider,budget:80,calls:1,workers:[actor]})
  const {realm,head,state}=read()
  const {id:taskId,fence}=state.work.missions[0].tasks[0]
  const path='/api/machine/command'
  const request=(input:Fields)=>client(origin).post(path,signRequest(secret,origin,path,input))
  const claims=Array.from({length:100},()=>({realm,head,id:randomUUID(),cmd:{type:'work.claim',missionId,taskId,fence}}))
  const outcomes=await Promise.allSettled(claims.map(request))
  const winners=outcomes.filter(o=>o.status==='fulfilled')
  assert.equal(winners.length,1,JSON.stringify([...new Set(outcomes.map(r=>r.status==='rejected'?r.reason?.message:'accepted'))]))
  for(const outcome of outcomes)if(outcome.status==='rejected')assert.match(outcome.reason.message,/409/)
  const winner=claims[outcomes.indexOf(winners[0])]
  const lookup=async()=>(await owner.post('/api/org/read',{realm})).book
  const before=await lookup()
  const lease=before.state.work.missions[0].tasks[0].lease
  assert(lease&&before.state.work.quotas)
  assert.equal(lease.id,winner.id)
  for(const entry of [before.state.work.missions[0],before.state.work.quotas[0]])assert.equal(entry.reserved,70)
  const response=winners[0].value
  assert.equal(response.realm,realm)
  assert.equal(response.actor.id,actor)
  assert.equal(response.head,before.head)
  for(let i=0;i<100;i++)assert.deepEqual(await request(winner),response)
  await assert.rejects(request({...winner,head:before.head,cmd:{...winner.cmd,fence:55}}),/409 Request ID conflict/i)
  assert.deepEqual(await lookup(),before)
  const worker={secret}
  const pin={missionId,taskId,fence:lease.fence,leaseId:lease.id}
  return {worker,pin,report:{contenders:100,winner:winner.id,conflicts:99,retries:100,alteredBytesRejected:true}}
}
