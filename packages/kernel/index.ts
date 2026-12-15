import {jwk,sign,validKey,verifyJwk,type PublicKey} from '../pq/index.ts'
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
import {actors} from './actors.ts'
import * as cases from '../cases/index.ts'
import * as designer from '../designer/index.ts'
import * as governance from '../governance/index.ts'
import * as work from '../work/index.ts'
import * as adoption from '../adoption/index.ts'
import * as resources from '../resources/index.ts'
import * as exchange from '../exchange/index.ts'
import release from '../../examples/release.json' with {type:'json'}
import permit from '../../examples/permit.json' with {type:'json'}
import purchase from '../../examples/purchase.json' with {type:'json'}
import change from '../../examples/process-change.json' with {type:'json'}


export type User={id:string,name:string}
import type {Command} from '../types.ts'
import type {Actor} from '../governance/types.ts'
export type {Actor,Command}
export type Approval={type:string,userId:string,digest:string,publicKey?:string,[key:string]:unknown}
type Rotation={kid:string,publicKey:JsonWebKey,transition?:{body:unknown,signature:string}}
export type Signer={publicKey:JsonWebKey,sign:(body:unknown)=>string,kid?:string,history?:Rotation[]}
export type JournalEntry={
  body:{
    realm:string,id:string,time:string,actor:string,command:Command,seq:number,
    previous:string|null,stateDigest:string,signingKid?:string,proof?:Approval,
    participantName?:string,runtime?:string,assurance?:string
  }
  digest:string,signature:string
}
export type Ledger={
  realm:string,profile:string,publicKey:JsonWebKey,events:JournalEntry[],
  head:string|null,keyHistory?:Rotation[],witness?:unknown
}
export type Book<S=State>=Ledger & {state:S,seal:string,head:string}
export type Verification={valid:true,count:number,head:string,replayed?:boolean,error?:never}|
  {valid:false,error:string,count?:never,head?:never,replayed?:never}
type Options={name?:string,formed?:boolean,realm?:string,now?:string}
type State=ReturnType<typeof genesis>
const clean=<T>(x:T):T=>JSON.parse(JSON.stringify(x))
function ordered(x:unknown):unknown{
  if(!x||typeof x!=='object') return x
  if(Array.isArray(x)) return x.map(ordered)
  return Object.fromEntries(Object.keys(x).sort().map(k=>[k,ordered((x as Record<string,unknown>)[k])]))
}
export const bytes=(x:unknown)=>new TextEncoder().encode(JSON.stringify(ordered(x)))
export const hash=(x:unknown)=>'sha256:'+bytesToHex(sha256(bytes(x)))
const encode=(x:Uint8Array)=>btoa(String.fromCharCode(...x)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
// Only explicit offline key initialization exports the signing seed.
export function generatePrivateJwk(){
  const secret=crypto.getRandomValues(new Uint8Array(32))
  try{return {...jwk(secret),priv:encode(secret)}}finally{secret.fill(0)}
}
function signingSeed(input:unknown){
  if(input===undefined)return crypto.getRandomValues(new Uint8Array(32))
  if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length!==4||
    !Object.hasOwn(input,'priv'))throw Error('Expected a private ML-DSA-65 JWK')
  const {priv,...publicKey}=input as Record<string,unknown>
  if(!validKey(publicKey)||typeof priv!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(priv))
    throw Error('Expected a private ML-DSA-65 JWK')
  const secret=Uint8Array.from(atob(priv.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
  if(encode(secret)!==priv||!secret.some(Boolean)){
    secret.fill(0)
    throw Error('Invalid ML-DSA-65 signing seed')
  }
  return secret
}
export function keypair(input?:unknown){
  const secret=signingSeed(input)
  const publicKey=jwk(secret)
  if(input!==undefined&&(input as PublicKey).pub!==publicKey.pub){
    secret.fill(0)
    throw Error('ML-DSA-65 public key differs from signing seed')
  }
  return {publicKey,sign:(data:unknown)=>encode(sign(secret,bytes(data)))}
}
function seal({profile,realm,head,events}:Ledger){return {profile,realm,head,count:events.length}}
function commit(book:Ledger,state:State,key:Signer,id:string,actor:string,command:Command):Book{
  const normalized=clean(state)
  const body=clean({realm:book.realm,id,time:state.now,actor,command,seq:book.events.length+1,previous:book.head,stateDigest:hash(normalized)})
  const digest=hash(body)
  const entry={body,digest,signature:key.sign(body)}
  const result={...book,state:normalized,events:[...book.events,entry],head:digest}
  return {...result,seal:key.sign(seal(result))}
}
export function verify(input:unknown,pin:string,expectedHead?:string):Verification {
  const book=input as Book
  try {
    if(book.profile!=='web5-local/1'||!book.events.length||!pin||pin!==hash(book.publicKey)) throw Error('Unexpected signer or profile')
    const pub=(k:JsonWebKey)=>{
      if(!validKey(k)||Object.keys(k).length!==3)throw Error('Invalid public key')
      return k
    }
    let key=pub(book.publicKey)
    const valid=(sig:string,data:unknown)=>verifyJwk(key,bytes(data),sig)
    const keys=new Map([[pin,key]])
    if(book.keyHistory!==undefined){
      const history=book.keyHistory
      if(!Array.isArray(history)||history[0]?.kid!==pin||hash(history[0].publicKey)!==pin)throw Error('Invalid key history')
      let previousKid=pin
      for(const {publicKey,kid,transition} of history.slice(1)){
        const body={type:'web5.rotate.v1',purpose:'journal',previousKid,kid,publicKey}
        if(!transition||keys.has(kid)||hash(publicKey)!==kid||hash(body)!==hash(transition?.body)||!valid(transition.signature,body))throw Error('Invalid signer transition')
        key=pub(publicKey)
        keys.set(kid,key)
        previousKid=kid
      }
    }
    const order=[...keys.keys()]
    let generation=0
    let previous=null
    const ids=new Set()
    for(const [i,e] of book.events.entries()){
      const b=e.body
      const index=order.indexOf(b.signingKid===undefined?pin:b.signingKid)
      if(index<generation)throw Error('Unexpected signing key')
      generation=index
      key=keys.get(order[index])!
      if(b.seq!==i+1 || ids.has(b.id)|| b.previous!==previous||b.realm!==book.realm||hash(b)!==e.digest||!valid(e.signature,b)) throw Error('Invalid event '+(i+1))
      previous=e.digest; ids.add(b.id)
    }
    if(generation!==order.length-1)throw Error('Signer rollback')
    if(previous!==book.head||!valid(book.seal,seal(book))||hash(book.state)!==book.events.at(-1)!.body.stateDigest) throw Error('Snapshot or seal mismatch')
    if(expectedHead&&expectedHead!==book.head) throw Error('Head differs from trusted receipt')
    return {valid:true,count:book.events.length,head:book.head}
  }catch(e){return {valid:false,error:e instanceof Error?e.message:String(e)}}
}

export function create(key:Signer,{name='Northstar Works',formed=true,realm=crypto.randomUUID(),now=new Date().toISOString()}:Options={}){
  if(typeof name!=='string'||name.trim().length<3||name.length>90)throw Error('Provide a workspace name between 3 and 90 characters')
  const state=genesis(name,formed,realm,now,actors)
  return commit({profile:'web5-local/1',realm,events:[],head:null,publicKey:key.publicKey},state,key,'genesis','system',{type:'realm.create',name,formed,roster:2})
}
function genesis(name:string,formed:boolean,realm:string,now:string,actors:Actor[]){
  return {now,governance:governance.initial(actors,{name:name.trim(),formed,hash,nonce:realm,now}),
    cases:cases.initial(), designer:designer.initial([release,permit,purchase,change]),
    work:work.initial(actors),resources:resources.initial(actors),exchange:exchange.initial(actors),adoption:adoption.initial(actors)}
}
function check(x:unknown,depth=0){
  if(depth>32)throw Error('Request too deep')
  if(x&&typeof x==='object')for(const [k,v] of Object.entries(x)){
    if(['__proto__','prototype','constructor'].includes(k))throw Error('Reserved field')
    check(v,depth+1)
  }
}
export function execute(book:Book,key:Signer,{actorId,cmd,id,head}:{actorId:string,cmd:Command,id:string,head:string}){
  if(!/^[a-zA-Z0-9_-]{1,128}$/.test(id)||typeof id!=='string'||typeof cmd?.type!=='string')throw Error('Missing command or request ID')
  check(cmd)
  if(hash(key.publicKey)!==hash(book.publicKey))throw Error('Wrong signing key')
  const integrity=verify(book,hash(key.publicKey))
  if(!integrity.valid)throw Error(integrity.error)
  const prior=book.events.find(e=>e.body.id===id)
  if(prior){
    if(prior.body.actor!==actorId||hash(prior.body.command)!==hash(cmd)) throw Error('Request ID conflict')
    return book
  }
  if(head!==book.head)throw Object.assign(Error('Workspace changed. Review the latest state before submitting again.'),{code:'stale'})
  return commit(book,transition(book.state,actorId,cmd,id),key,id,actorId,cmd)
}
function transition(state:State,actorId:string,cmd:Command,id:string){
  const s=structuredClone(state)
  const g=s.governance
  const people=governance.actorsAt(g,s.now)
  const actor=people.find(a=>a.id===actorId)
  if(!actor)throw Error('Unknown principal')
  if(cmd.type==='session.advance'){
    if(typeof cmd.hours!=='number'||!Number.isInteger(cmd.hours)||cmd.hours<=0||cmd.hours>8760)throw Error('Invalid time advance')
    s.now=new Date(Date.parse(s.now)+cmd.hours*3600000).toISOString()
  }else{
    if(!g.formed&&!['gov.found','gov.consent','gov.withdraw','gov.constitute'].includes(cmd.type))throw Error('Ratify the charter first')
    const prefix=cmd.type.split('.')[0]
    const ctx={actor,actors:people,id,now:s.now,hash,definitions:s.designer.definitions,cases:s.cases,
      policy:hash({version:g.version,roster:g.roster,epochs:g.epochs,people,charter:g.charter})}
    const input=structuredClone(cmd)
    switch(prefix){
      case 'case': cases.apply(s.cases,input,ctx);break
      case 'design': designer.apply(s.designer,input,ctx);break
      case 'gov': governance.apply(g,input,ctx);break
      case 'work': work.apply(s.work,input,ctx);break
      case 'resource': resources.apply(s.resources,input,ctx);break
      case 'exchange': exchange.apply(s.exchange,input,ctx);break
      case 'adopt': adoption.apply(s.adoption,input,ctx);break
      default: throw Error('Unknown command')
    }
  }
  return clean(s)
}

// Recompute every commitment with the installed evaluator. No signing key is needed.
export function replay(input:unknown,pin:string,expectedHead?:string):Verification{
  const book=input as Book
  const report=verify(book,pin,expectedHead)
  if(!report.valid)return report
  let seq=0
  try{
    let state:State
    for(const {body:b} of book.events){
      seq=b.seq
      const cmd=b.command
      check(cmd)
      if(seq===1){
        if(b.id!=='genesis'||b.actor!=='system'||cmd.type!=='realm.create'||(cmd.roster!==undefined&&cmd.roster!==2)||typeof cmd.name!=='string'||typeof cmd.formed!=='boolean')
          throw Error('Unsupported genesis')
        state=clean(genesis(cmd.name,cmd.formed,book.realm,b.time,cmd.roster===2?actors:actors.slice(0,10)))
      }else state=transition(state!,b.actor,cmd,b.id)
      if(b.time!==state.now||hash(state)!==b.stateDigest)throw Error('State commitment differs')
    }
    return {...report,replayed:true}
  }catch(e){return {valid:false,error:'Replay stopped at event '+seq+': '+(e instanceof Error?e.message:String(e))}}

}
export function view<S extends Pick<State,'governance'|'cases'|'designer'|'now'>>(book:Book<S>,actorId:string){
  const s=book.state
  const people=governance.actorsAt(s.governance,s.now)
  return {...s,actors:people,actor:people.find(a=>a.id===actorId)??people[0],realm:book.realm,head:book.head,
    cases:{items:s.cases.items.map(c=>cases.project(c,s.now))},definitions:s.designer.definitions,events:book.events}
}
export function seed(key:Signer,options:Options={}){
  let book=create(key,options)
  let count=0
  const doIt=(actorId:string,cmd:Command)=>book=execute(book,key,{head:book.head,id:'sample-'+(++count),actorId,cmd})
  const start=(caseId:string,process:string,title:string,owner:string,actions:[string,string,string][])=>{
    doIt(owner,{type:'case.open',caseId,process,title})
    for(const [i,[actor,action,evidence]] of actions.entries())doIt(actor,{type:'case.act',caseId,revision:i+1,action,evidence,outcome:'accept'})
  }
  start('REL-104','release','Wallet sync · v2.4','ian',[
    ['atlas','implement','Build 2.4.0-rc1 · candidate 9bd72e'],
    ['forge','test','Clean rebuild and integration tests passed'],
    ['sage','review','Reviewed error recovery and offline synchronization']])
  start('PER-231','permit','Cedar Grove · Building B','june',[
    ['june','submit','Drawing set B · May revision'],['ledger','pay','Synthetic receipt 10039']])
  start('PO-082','purchase','Orchard Park · heat pumps','ian',[
    ['ian','quote','Supply quote for 24 units'],['sage','forecast','Estimated service costs over five years']])
  start('PER-230','permit','Westlake · site access','ian',[
    ['ian','submit','Access plan A'],['maya','inspect','Site report 118'],['ledger','pay','Receipt 10035'],['sol','decide','Approved with reviewed drawing set']])
  return book
}
