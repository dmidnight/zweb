import {type Definition,initial as initialCases} from '../cases/index.ts'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {init,apply,guard,sourceBody,validateSignature} from './live.ts'
import {hash,keypair} from '../kernel/index.ts'
import {sample} from './index.ts'
import permit from '../../examples/permit.json' with {type:'json'}
const now='2026-11-01T12:00:00.000Z'
function setup(realm:string){
  const actors=['owner','reconciler','publisher'].map(id=>({id,kind:'person',controller:id,roles:[id]}))
  const state={designer:{definitions:[permit as Definition]},work:{missions:[]},cases:initialCases()}
  init(state,actors[0],{realm})
  let i=0
  const send=(role:string,type:string,fields:Record<string,unknown>={})=>{
    const batch=state.adoption.batches.at(-1)
    const ctx={actor:actors.find(a=>a.id===role),actors,id:realm+(++i),hash,now}
    const cmd={type:'adopt.'+type,batchId:batch?.id,snapshotHash:batch?.snapshot,revision:batch?.revision,
      generation:batch?.admitted?.writerGeneration,...fields}
    assert.ok(apply(state,cmd,ctx))
    return cmd
  }
  return {send,state}
}
function sign<T>(key:ReturnType<typeof keypair>,body:T){return {publicKey:key.publicKey,signature:key.sign(body),body}}
test('handover requires an exact public ML-DSA-65 key and a signature over the full body',()=>{
  const key=keypair()
  const receipt=sign(key,{source:'provider',cutoff:now})
  const pin=hash(receipt.publicKey)
  assert.deepEqual(validateSignature(receipt,pin,hash),receipt.body)
  for(const publicKey of [
    {...receipt.publicKey,priv:'invalid'},
    {...receipt.publicKey,kid:'unbound'},
    {...receipt.publicKey,alg:'ES256'},
    {kty:'EC',crv:'P-256',x:'a'.repeat(43),y:'b'.repeat(43)}
  ]){
    assert.throws(()=>validateSignature({...receipt,publicKey},hash(publicKey),hash),/Wrong source/)
    assert.throws(()=>receiverId(publicKey),/ML-DSA-65/)
  }
  for(const signature of ['A'.repeat(86),receipt.signature+'=',key.sign({...receipt.body,source:'other'})]){
    assert.throws(()=>validateSignature({...receipt,signature},pin,hash),/Invalid source signature/)
  }
})
test('adoption · rejects false source stops, fences old writer and resumes one fresh review with retained uncertainty',()=>{
  const source=setup('sender-01'),snapshot=sample(now)
  const key=keypair(), sourcePin=hash(key.publicKey)
  source.send('owner','stage',{snapshot,sourcePin})
  const b=source.state.adoption.batches[0]
  const stop={cutoff:b.cutoff,reference:'provider record',sourcePin}
  const receipt=sign(key,sourceBody(b,'sender-01'))
  assert.throws(()=>source.send('reconciler','stop',{...stop,receipt:sign(key,sourceBody(b,'other'))}),/bind/)
  assert.throws(()=>source.send('reconciler','stop',{...stop,receipt:sign(keypair(),receipt.body)}),/Wrong source/)
  source.send('reconciler','stop',{...stop,receipt})
  source.send('publisher','admit',{stopId:b.stopped!.id})
  const destination='receiver-01'
  source.send('owner','exit',{destination})
  const {id:proposal,manifest}=source.state.adoption.exit!
  assert.throws(()=>guard(source.state,{type:'member.join'}),/paused/)
  assert.throws(()=>source.send('owner','seal',{destination,proposal,manifest}),/Independent/)
  const command=source.send('reconciler','seal',{proposal,destination,manifest})
  assert.throws(()=>guard(source.state,{type:'member.join'}),/permanently/)
  assert.throws(()=>source.send('owner','cancel',{proposal}),/permanently/)
  const dest=setup(destination)
  const body={time:now,command,realm:'sender-01'}
  const incoming={batch:b,pin:sourcePin,receipt:sign(key,body),head:hash(body)}
  assert.throws(()=>dest.send('owner','receive',{...incoming,batch:{...b,issues:['tampered']}}),/manifest/)
  assert.throws(()=>setup('other-id').send('owner','receive',incoming),/addressed/)
  dest.send('owner','receive',incoming)
  const next=dest.state.adoption.batches[0]
  assert.equal(next.pendingCents,8400)
  assert.equal(next.objects[0].deadline,snapshot.rows[0].deadline)
  assert.equal(next.objects[0].appeal,true)
  assert.equal(next.links.length,0)
  assert.throws(()=>dest.send('owner','receive',incoming),/already/)
  assert.throws(()=>dest.send('owner','open',{key:'P-42'}),/writer/)
  dest.send('reconciler','stop',stop)
  dest.send('publisher','admit',{stopId:next.stopped!.id})
  dest.send('owner','open',{key:'P-42'})
  assert.throws(()=>dest.send('owner','open',{key:'P-42'}),/Already/)
  assert.equal(dest.state.cases.items.length,1)
  assert.equal(dest.state.cases.items[0].effects.length,0)
})

import {unpack,reconcile} from './receive.ts'
import {recipient,seal,open,fingerprint} from './archive.ts'
test('offline reader · encrypted archive preserves unresolved duties and rejects mismatches',async()=>{
  const {send,state}=setup('sender-01')
  const k=keypair(),sourcePin=hash(k.publicKey)
  send('owner','stage',{snapshot:sample(now),sourcePin})
  const b=state.adoption.batches[0]
  send('reconciler','stop',{receipt:sign(k,sourceBody(b,'sender-01')),cutoff:b.cutoff,sourcePin,reference:'source'})
  send('publisher','admit',{stopId:b.stopped!.id})
  const destination='receiver-01'
  send('owner','exit',{destination})
  const {id:proposal,manifest}=state.adoption.exit!
  const command=send('reconciler','seal',{proposal,destination,manifest})
  const book={realm:'sender-01',state,events:[{body:{command}}]}
  const seed=crypto.getRandomValues(new Uint8Array(64))
  const invite=recipient(seed,destination)
  const doc=await seal({book},invite,'exit',destination)
  const received=await unpack(doc,seed,destination)
  const report=reconcile(received,destination)
  assert.equal(report.pendingCents,8400)
  assert.equal(report.dispatch,false)
  assert.equal(report.duties.length,2)
  assert.throws(()=>reconcile(received,'wrong-target'))
  await assert.rejects(unpack(doc,crypto.getRandomValues(new Uint8Array(64)),destination))
  await assert.rejects(unpack(doc,seed,'wrong-target'))
  await assert.rejects(seal({book},invite,'exit','wrong-target'))
  await assert.rejects(open(doc,seed,destination,'review'))
  await assert.rejects(unpack({...doc,profile:'handover-review/1'},seed,destination))
  await assert.rejects(unpack({...doc,unknown:true},seed,destination))
  for(const field of ['salt','iv','ciphertext','encapsulation'] as const){
    const original=doc[field]
    const altered=(original[0]==='A'?'B':'A')+original.slice(1)
    await assert.rejects(unpack({...doc,[field]:altered},seed,destination))
  }
  const copy=await seal(b,invite,'review',destination)
  assert.deepEqual(JSON.parse(await open(copy,seed,destination,'review')),b)
  await assert.rejects(unpack(copy,seed,destination))
  assert.match(await fingerprint(invite),/^sha256:[0-9a-f]{64}$/)
  assert.notEqual(await fingerprint(invite),await fingerprint(recipient(seed,'another-realm')))
  assert.notEqual((await seal({book},invite,'exit',destination)).encapsulation,doc.encapsulation)
  seed.fill(0)
})

test('authenticated kernel · membership, effects and process actions stay frozen after exit and replay',async()=>{
  const {create,execute,replay}=await import('../kernel/live.ts')
  const owner={id:'principalA',name:'Operator'},witness={id:'principalB',name:'Independent'}
  const evidence=(u:{id:string})=>({type:'web5.approve.v1',userId:u.id,digest:hash(u.id)})
  const key=keypair()
  let book=create(key,{user:owner,name:'Transfer authority',proof:evidence(owner)})
  const issue=(user:typeof owner,cmd:{type:string,[k:string]:unknown})=>{
    book=execute(book,key,{id:'r'+book.events.length,head:book.head,user,cmd,proof:evidence(user)})
  }
  const grant={roles:['reconciler'],tokenHash:hash('invitation')}
  issue(owner,{type:'member.invite',...grant,expiresAt:new Date(Date.now()+60000).toISOString()})
  issue(witness,{type:'member.join',...grant})
  issue(owner,{type:'adopt.exit',destination:'receiving-realm'})
  const {id:proposal,destination,manifest}=book.state.adoption.exit!
  assert.throws(()=>issue(owner,{type:'member.remove',userId:witness.id}),/paused/)
  issue(witness,{type:'adopt.seal',proposal,destination,manifest})
  for(const type of ['dispatch.release','design.activate','member.remove','gov.propose'])assert.throws(()=>issue(owner,{type}),/permanently/)
  const result=replay(book,hash(key.publicKey),book.head)
  assert.ok(result.valid,result.error)
})

import {acceptReview,receiverId} from './continuation.ts'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
test('independent receiver · one fresh assignment survives restart with no dispatch or duplicate',()=>{
  const dir=mkdtempSync(join(tmpdir(),'receiver-'))
  try{
    const custodian=keypair(),reviewer=keypair(),other=keypair()
    const targetRealm=receiverId(custodian.publicKey)
    const time=(ms:number)=>new Date(Date.now()+ms).toISOString()
    const report={sourceRealm:'origin',targetRealm,head:hash('cutoff'),cutoff:time(-60000),duties:[{source:'ref',key:'open'}]}
    function assignment(person:ReturnType<typeof keypair>,until:number){
      const mandate=sign(custodian,{type:'review.assign.v1',head:report.head,receiver:targetRealm,source:'ref',key:'open',reviewer:person.publicKey,
        from:time(-10000),until:time(until)})
      const {body,signature}=sign(person,{type:'review.accept.v1',mandate:hash(mandate.body),at:time(-5000)})
      return {mandate,acceptance:{body,signature}}
    }
    assert.throws(()=>acceptReview(report,assignment(reviewer,-1000),dir),/unexpired/)
    assert.throws(()=>acceptReview(report,assignment(custodian,60000),dir),/independent/)
    const packet=assignment(reviewer,60000)
    for(const field of ['mandate','acceptance'] as const){
      const corrupt=structuredClone(packet)
      corrupt[field].signature=other.sign(corrupt[field].body)
      assert.throws(()=>acceptReview(report,corrupt,dir),/Signature does not match/)
    }
    const first=acceptReview(report,packet,dir)
    assert.equal(first.dispatch,false)
    assert.deepEqual(acceptReview(report,packet,dir),first)
    assert.throws(()=>acceptReview(report,assignment(other,60000),dir),/already assigned/)
  }finally{rmSync(dir,{recursive:true,force:true})}
})
