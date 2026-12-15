import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {create,execute,replay} from '../kernel/live.ts'
import {hash,keypair} from '../kernel/index.ts'

test('live realm journal replays every custody decision and fences removal before dispatch',()=>{
  const key=keypair()
  const proof=(user:{id:string})=>({type:'web5.approve.v1',userId:user.id,digest:hash(crypto.randomUUID())})
  const user={id:'owner',name:'Owner'}
  let book=create(key,{user,name:'Finance',proof:proof(user)})
  function send(id:string,type:string,fields:Record<string,unknown>={}){
    const user={id,name:id}
    book=execute(book,key,{user,proof:proof(user),cmd:{...fields,type},id:crypto.randomUUID(),head:book.head})
    return book.state.resources
  }
  for(const role of ['custodian','oracle','director','reconciler']){
    const grant={roles:[role],tokenHash:hash(crypto.randomUUID())}
    send('owner','member.invite',{...grant,expiresAt:new Date(Date.now()+86400000).toISOString()})
    send(role,'member.join',grant)
  }
  const {id:accountId}=send('owner','resource.register',{
    name:'Storage pool',issued:1500,unit:'byte-hours',source:'oracle',custodian:'custodian',emergency:'reconciler',
    scope:'Backups',method:'remove account',freezeRoute:'call scheduler',evidence:'plan',freshness:24,hours:1,
    endsAt:new Date(Date.now()+86400000).toISOString()
  }).accounts[0]
  send('oracle','resource.observe',{accountId,upstream:'provider',evidence:'statement',amount:1500,sequence:1})
  const order=send('owner','resource.request',{accountId,purpose:'Archive',recipient:'owner',maximum:550,evidence:'estimate'}).orders[0]
  const {approval}=send('director','resource.approve',{accountId,orderId:order.id,digest:order.digest}).orders[0]
  send('owner','member.remove',{userId:'custodian'})
  assert.throws(()=>send('custodian','resource.dispatch',{accountId,orderId:order.id,digest:approval!.digest}),/Membership/)
  const a=book.state.resources.accounts[0]
  assert.equal(a.held,550)
  assert.equal(a.cutoffs.length,1)
  assert.equal(replay(book,hash(key.publicKey)).valid,true)
})
