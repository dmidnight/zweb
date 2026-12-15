import {test} from 'bun:test'
import { isDeepStrictEqual } from 'node:util'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import {Ajv2020 as Ajv} from 'ajv/dist/2020.js'

type Action = {
  id:string
  requires:string[]
  independentOf:string[]
  role:string
  kind:string
  evidence:string[]
  effect?:string
}
type Definition = {object:string, actions:Action[]}
type Claim = {role:string, kind:string, controller:string, proofs:string[]}
type Packet = {target:string, governedBy:string, base:string, candidate:string, review?:string}
type Approval = {signer:string, under:string, packet:Packet}

const read = (path:string) => readFileSync(path, 'utf8')
const json = (path:string):unknown => JSON.parse(read(path))
function definition(path:string):Definition {
  const data=json(path)
  assert.ok(validators.process(data), JSON.stringify(validators.process.errors))
  return data as Definition
}
const validators = Object.fromEntries(['process','command','event'].map(name =>
  [name, new Ajv({strict:true}).compile(JSON.parse(read('contracts/'+name+'.schema.json')))]))

// Small specification oracle. The fixtures supply authenticated controllers,
// scoped roles and verified evidence profiles. This is not an authorization API.
function graph(process:Definition) {
  assert.ok(validators.process(process), JSON.stringify(validators.process.errors))
  const actions = new Map(process.actions.map(a => [a.id,a]))
  assert.equal(actions.size,process.actions.length,'duplicate action')
  function ancestors(id:string, path:string[]=[]):Set<string> {
    assert(!path.includes(id),'cycle')
    const action = actions.get(id)
    assert(action, 'unknown action')
    const result = new Set(action.requires.flatMap(r => [r,...ancestors(r,[...path,id])]))
    for (const other of action.independentOf) assert(result.has(other),'unrelated reviewer constraint')
    return result
  }
  for (const id of actions.keys()) ancestors(id)
  return {actions,ancestors}
}

// Independent synthetic messages. Never derive supplied roles or proofs from the rule being tested.
const samples:Record<string,Record<string,[string,string,string]>>={
  release:{implement:['developer','agent','candidate'], test:['runner','system','clean-build'],
    review:['reviewer','agent','independent-verdict'], authorize:['owner','person','signed-release']},
  permit:{submit:['applicant','person','signed-application'],inspect:['examiner','person','inspection'],
    pay:['cashier','system','payment-receipt'], decide:['officer','person','signed-disposition']},
  purchase:{quote:['buyer','person','supplier-quote'],forecast:['analyst','agent','cost-model'],
    reconcile:['controller','system','ledger-match'],approve:['director','person','signed-order'],
    measure:['auditor','person','observed-cost']},
  'process-change':{revise:['designer','agent','draft-revision'],compare:['compiler','system','semantic-diff'],
    simulate:['runner','system','comparison-report'],review:['reviewer','person','independent-verdict'],
    approve:['publisher','person','signed-packet'],activate:['registry','system','activation-check']}
}
function simulate(definition:Definition) {
  const {actions,ancestors} = graph(definition)
  const facts = new Map<string,string>()
  const history:{id:string,invalidated:string[],effect?:string}[] = []
  function attempt(id:string, overrides:Partial<Claim>={}) {
    const a = actions.get(id)
    assert(a)
    const [role,kind,proof]=samples[definition.object][id]
    const p = {role,kind,controller:role,proofs:[proof], ...overrides}
    if (!p.controller) return 'unknown'
    if (!a.requires.every(r=>facts.has(r))) return 'blocked'
    if (a.role !== p.role || a.kind !== p.kind) return 'forbidden'
    if (a.independentOf.some(r=>facts.get(r)===p.controller)) return 'conflict'
    if (!a.evidence.every(e=>p.proofs.includes(e))) return 'missing'
    const invalidated = [...facts.keys()].filter(r=>r===id || ancestors(r).has(id))
    for (const r of invalidated) facts.delete(r)
    facts.set(id,p.controller)
    history.push({id,invalidated,effect:a.effect})
    return 'accepted'
  }
  return {attempt,facts,history}
}

for (const [name,start,review,gate,remains,effect] of [
  ['release','implement','review','authorize',[],'deploy'],
  ['permit','submit','inspect','decide',['pay'],'notify'],
  ['purchase','quote','forecast','approve',[],'send-order']
] as const) {
  const def=definition('examples/'+name+'.json')
  test(name+' · authority, proof, independent review, effects and selective correction',()=>{
    const {attempt,facts,history}=simulate(def)
    assert.equal(attempt(gate),'blocked')
    assert.equal(attempt(start,{proofs:[]}),'missing')
    assert.equal(attempt(start,{role:'other'}),'forbidden')
    assert.equal(history.length,0)
    for (const a of def.actions) {
      if (a.id===review) assert.equal(attempt(review,{controller:facts.get(start)}),'conflict')
      if (a.id===gate) assert.equal(attempt(gate,{kind:'agent'}),'forbidden')
      assert.equal(attempt(a.id),'accepted')
    }
    assert.deepEqual(history.map(h=>h.effect).filter(Boolean),[effect])
    assert.equal(attempt(start),'accepted')
    assert.deepEqual([...facts.keys()].sort(),[start,...remains].sort())
    assert.equal(attempt(gate),'blocked')
    assert(history.at(-1)?.invalidated.includes(gate))
    assert.equal(history.length,def.actions.length+1)
  })
}
test('change case · iteration cancels review and requires independent human sign-off',()=>{
  const {attempt,history,facts}=simulate(definition('examples/process-change.json'))
  for (const action of ['revise','compare','simulate','review'])
    assert.equal(attempt(action),'accepted')
  assert.equal(attempt('approve',{kind:'agent'}),'forbidden')
  assert.equal(attempt('approve',{controller:'designer'}),'conflict')
  assert.equal(attempt('approve',{proofs:[]}),'missing')
  assert.equal(attempt('approve'),'accepted')
  assert.equal(attempt('revise'),'accepted')
  assert.deepEqual([...facts.keys()],['revise'])
  assert.equal(attempt('activate'),'blocked')
  for (const action of ['compare','simulate','review','approve','activate'])
    assert.equal(attempt(action),'accepted')
  assert.equal(history.filter(h=>h.id==='approve').length,2)
})

// Abstract publication gate. Digests stand in for immutable packets.
// Approval records represent already verified human proofs under a specific lock.
function publish(heads:Record<string,string>, proposal:Packet, approval:Approval, livePublishers:Set<string>) {
  if (heads.governance!==proposal.governedBy || heads[proposal.target]!==proposal.base)
    return 'stale'
  if (approval.under!==heads.governance || !livePublishers.has(approval.signer))
    return 'denied'
  if (!isDeepStrictEqual(proposal,approval.packet))
    return 'changed'
  heads[proposal.target]=proposal.candidate
  return 'activated'
}

test('governance changes · predecessor rules apply and superseded cases cannot activate',()=>{
  const heads={governance:'G1',permit:'P1'}
  const live=new Set(['officer'])
  const change={target:'governance',governedBy:'G1',base:'G1',candidate:'G2'}
  const pending={target:'permit',governedBy:'G1',base:'P1',candidate:'P2'}
  const proof={signer:'officer',packet:change,under:'G1'}
  assert.equal(publish(heads,change,{...proof,under:'G2'},live),'denied')
  assert.equal(publish(heads,change,proof,live),'activated')
  assert.equal(publish(heads,pending,{...proof,packet:pending},live),'stale')
  assert.deepEqual(heads,{governance:'G2',permit:'P1'})
})

test('publication · changed evidence, revocation and competing candidates',()=>{
  const heads={governance:'G1',permit:'P1'}
  const live=new Set(['officer'])
  const a={target:'permit',governedBy:'G1',base:'P1',candidate:'P2',review:'R1'}
  const b={...a,candidate:'P3'}
  const proof={signer:'officer',packet:a,under:'G1'}
  assert.equal(publish(heads,{...a,review:'R2'},proof,live),'changed')
  assert.equal(publish(heads,a,proof,new Set()),'denied')
  assert.equal(publish(heads,b,{...proof,packet:b},live),'activated')
  assert.equal(publish(heads,a,proof,live),'stale')
  assert.equal(heads.permit,'P3')
})
test('reject ill-formed graphs',()=>{
  for (const [prop,value] of [['requires',['unknown']],['requires',['review']],['independentOf',['test']],['id','test'],['actor','forged']]) {
    const def=definition('examples/release.json')
    Object.assign(def.actions[0],{[String(prop)]:value})
    assert.throws(()=>graph(def))
  }
})
test('command and event have separate trust boundaries',()=>{
  const d='sha256:'+'1'.repeat(64)
  const base={realm:'one',object:'abc',lock:d,action:'pay',outcome:'received',evidence:[d]}
  const command={...base,profile:'command/1',expectedRevision:0,requestId:'r1',input:{},originProofs:[],lease:null}
  assert(validators.command(command))
  for (const key of ['principal','role','time','effects','grant','invalidates'])
    assert(!validators.command({...command,[key]:'untrusted'}))
  const event={...base,profile:'event/1',revision:1,previous:null,command:d,principal:'runner',kind:'system',
    decision:d,execution:d,time:'2026-12-14T00:00:00.000Z',links:[],payload:d,effects:[],epoch:'e1'}
  assert(validators.event(event))
  assert(!validators.event({...event,payload:'plaintext'}))
  assert(!validators.event({...event,revision:0}))
  assert(!validators.event({...event,previous:d}))
  assert(!validators.event({...event,revision:2}))
  assert(validators.event({...event,revision:2,previous:d}))
})
test('local documentation links resolve',()=>{
  const broken:string[]=[]
  for (const f of ['README.md',...readdirSync('docs').filter(x=>x.endsWith('.md')).map(x=>'docs/'+x)])
    for (const [,url] of read(f).matchAll(/\]\(([^)#]+)(?:#[^)]*)?\)/g))
      if (!url.startsWith('https://') && !existsSync(resolve(dirname(f),url))) broken.push(f+' → '+url)
  assert.equal(broken.length,0,broken.join('\n'))
})
