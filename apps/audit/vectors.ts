import {hash,seed,keypair} from '../../packages/kernel/index.ts'
import {type Actor,type CaseItem,type Command,type Definition,available,apply,initial} from '../../packages/cases/index.ts'
import {mkdirSync,writeFileSync,readFileSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import {strict as assert} from 'node:assert'

process.chdir(fileURLToPath(new URL('.',import.meta.url)))
mkdirSync('fixtures',{recursive:true})
const save=(name:string,data:unknown)=>writeFileSync('fixtures/'+name,JSON.stringify(data))
const now='2026-01-01T12:00:00.000Z'
const end='2026-01-02T12:00:00.000Z'
const key=keypair(),book=seed(key,{now,name:'Wallet <&> 🍎\u2028'})
assert.deepEqual(Object.keys(book.publicKey).sort(),['alg','kty','pub'])
assert.equal(book.publicKey.kty,'AKP')
assert.equal(book.publicKey.alg,'ML-DSA-65')
assert.equal(Buffer.from((book.publicKey as {pub:string}).pub,'base64url').length,1952)
assert.equal(Buffer.from(book.seal,'base64url').length,3309)
save('journal.json',book)
save('corrupt.json',{...book,state:{...book.state,now:end}})
const mismatched=structuredClone(book)
mismatched.events[0]!.signature=keypair().sign(book.events[0]!.body)
save('mismatched.json',mismatched)
save('substituted.json',{...book,seal:book.events[0]!.signature})
save('truncated.json',{...book,seal:book.seal.slice(0,-1)})
save('extended.json',{...book,seal:book.seal+'AAAA'})
writeFileSync('fixtures/root',hash(book.publicKey))
writeFileSync('fixtures/head',book.head)
const inputs:unknown[]=[],expected:unknown[]=[]
const compare=(item:CaseItem,actor:Actor,now:string,cmd?:Command,id="probe")=>{
 const state={items:[structuredClone(item)]}
 const v=structuredClone({actor,item,now,cmd,id})
 inputs.push(v)
 if(!cmd){expected.push(available(state,item.id,{actor,now}));return}
 try{expected.push({event:apply(state,cmd,{id,actor,now,hash})})}
 catch(e){expected.push({error:(e as Error).message})}
}
for(const item of book.state.cases.items){
 for(const actor of book.state.governance.actors){
  compare(item,actor,now)
  compare(item,{...actor,suspended:true},now)
  for(const act of item.definition.actions)for(const outcome of ['accept','return','deny']){
   compare(item,actor,now,{type:'case.act',caseId:item.id,action:act.id,outcome,evidence:'x',revision:item.revision},'probe')
  }
 }
}
const definition:Definition=JSON.parse(readFileSync('../../examples/release.json','utf8'))
for(const [first,second] of [['review','test'],['test','review']] as const){
 for(const mode of ['same','changed','expired','controller']){
  const state=initial()
  const actor=(name:string):Actor=>{
   const {kind,role}=definition.actions.find(a=>a.id===name)!
   return {id:name,kind,roles:[role],controller:mode==='controller'&&name===second?'implement':name}
  }
  const run=(action:string,revision:number,id:string,extras:Partial<Command>={})=>{
   const cmd={type:'case.act',caseId:'release',action,revision,evidence:'version '+id,...extras}
   const at=mode==='expired'&&action===second?end:now
   compare(state.items[0]!,actor(action),at,cmd,id)
   try{apply(state,cmd,{id,actor:actor(action),now:at,hash})}catch(e){assert.equal((expected.at(-1) as {error:string}).error,(e as Error).message)}
  }
  apply(state,{type:'case.open',caseId:'release',process:'release',title:'Independent build'},{hash,id:'open',actor:actor('authorize'),now,definitions:[definition]})
  run('implement',1,'a',{validUntil:end})
  run(first,2,'b',{support:['a']})
  if(mode==='changed')run('implement',3,'new')
  run(second,2,'c',{support:['a']})
  run('authorize',4,'d')
 }
}
save('inputs.json',inputs)
save('expected.json',expected)
console.log(inputs.length+' cross-language vectors')

// Re-sign the last service event with a successor certified by the pinned root.
const rotated=structuredClone(book),next=keypair(),kid=hash(next.publicKey)
const body={type:'web5.rotate.v1',purpose:'journal',previousKid:hash(key.publicKey),kid,publicKey:next.publicKey}
rotated.keyHistory=[{kid:body.previousKid,publicKey:key.publicKey},
 {kid,publicKey:next.publicKey,transition:{body,signature:key.sign(body)}}]
const last=rotated.events.at(-1)!
last.body.signingKid=kid
last.digest=rotated.head=hash(last.body)
last.signature=next.sign(last.body)
rotated.seal=next.sign({profile:book.profile,realm:book.realm,head:rotated.head,count:rotated.events.length})
save('rotated.json',rotated)
writeFileSync('fixtures/rotated-head',rotated.head)
// Certify an intermediate key that never signed an event. The verifier must
// still follow both transitions and reject trailing unauthenticated history.
const middle=keypair(),middleKid=hash(middle.publicKey)
const fromRoot={...body,kid:middleKid,publicKey:middle.publicKey}
const fromMiddle={...body,previousKid:middleKid}
const history=[rotated.keyHistory[0]!,
  {kid:middleKid,publicKey:middle.publicKey,transition:{body:fromRoot,signature:key.sign(fromRoot)}},
  {kid,publicKey:next.publicKey,transition:{body:fromMiddle,signature:middle.sign(fromMiddle)}}]
save('multi.json',{...rotated,keyHistory:history})
save('trailing.json',{...book,keyHistory:history})
save('stale.json',{...rotated,seal:key.sign({profile:book.profile,realm:book.realm,head:rotated.head,count:rotated.events.length})})
const rollback=structuredClone(rotated)
const activated=rollback.events.at(-2)!,retired=rollback.events.at(-1)!
activated.body.signingKid=kid
activated.digest=hash(activated.body)
activated.signature=next.sign(activated.body)
retired.body.previous=activated.digest
retired.body.signingKid=body.previousKid
rollback.head=retired.digest=hash(retired.body)
retired.signature=key.sign(retired.body)
rollback.seal=next.sign({profile:book.profile,realm:book.realm,head:rollback.head,count:rollback.events.length})
save('rollback.json',rollback)
rotated.keyHistory[1]!.transition!.signature=next.sign(body)
save('untrusted.json',rotated)
