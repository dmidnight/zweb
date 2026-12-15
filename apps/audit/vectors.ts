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
save('journal.json',book)
save('corrupt.json',{...book,state:{...book.state,now:end}})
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
rotated.keyHistory[1]!.transition!.signature=next.sign(body)
save('untrusted.json',rotated)
