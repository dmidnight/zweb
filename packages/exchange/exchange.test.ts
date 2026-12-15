import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {actors} from '../kernel/actors.ts'
import {apply,initial,exportBundle,inspect,challengeDigest,readBundle} from './index.ts'
const at=(min=0)=>new Date(Date.UTC(2026,0,1,0,min)).toISOString()

function scenario(qualified=true){
  const state=initial(actors)
  let counter=0
  const execute=(op:string,actor='ian',extra={},minute=0)=>{
    const principal=actors.find(x=>x.id===actor)
    assert(principal)
    const context={actor:principal,actors,now:at(minute),id:'request-'+ ++counter}
    return apply(state,{type:'exchange.'+op,id:'request-1', ...extra},context)
  }
  const start={nonce:'fe'.repeat(32),qualified}
  execute('start','ian',start)
  const r=state.records[0]
  const consent={challenge:challengeDigest(r),consent:true}
  return {state,r,consent,execute,start}
}
test('exchange · signed statements in, narrower portable statement out',()=>{
  const {r,execute,consent,start}=scenario()
  assert.throws(()=>execute('start','ian',start),/already exists/)
  assert.throws(()=>execute('present','june',consent),/original applicant/)
  assert.throws(()=>execute('present','ian',{...consent,consent:false}),/consent/)
  execute('present','ian',consent)
  assert.throws(()=>execute('present','ian',consent),/already used/)
  assert.throws(()=>execute('issue','ian'),/publisher/)
  execute('issue','ada')
  assert.throws(()=>execute('issue','ada'),/already evaluated/)
  execute('import','ian')
  assert.equal(r.stage,'imported')
  const copy:ReturnType<typeof exportBundle>=JSON.parse(JSON.stringify(exportBundle(r)))
  assert(!JSON.stringify(copy).includes('6000'))
  assert(!JSON.stringify(copy).includes('activeAccount'))
  assert.deepEqual(inspect(copy.credential,copy.status,at()),{signature:true,verdict:'Valid'})
  assert.equal(inspect(copy.credential,null,at()).verdict,'Unknown status')
  copy.credential.payload.credentialSubject.id='changed'
  assert.equal(inspect(copy.credential,copy.status,at()).signature,false)
})
test('exchange · tampering and omitted evidence block issuance',()=>{
  const mutations:((s:ReturnType<typeof scenario>)=>void)[]=[
    ({state})=>{state.offer.payload.price.minor=300},
    ({r})=>{r.challenge.payload.replyKey='replacement'},
    ({r})=>{assert(r.application);r.application.payload.audience='substitution'},
    ({r})=>{r.inputs[0].payload.value=false},
    ({r})=>{r.inputs.pop()}
  ]
  for(const mutate of mutations){
    const s=scenario()
    s.execute('present','ian',s.consent)
    mutate(s)
    assert.throws(()=>s.execute('issue','ada'))
    assert(!s.r.decision)
  }
})
test('exchange · pin the ML-DSA-65 public key and reject algorithm and proof substitution',()=>{
  const {r,execute,consent}=scenario()
  execute('present','ian',consent)
  execute('issue','ada')
  const bundle=exportBundle(r)
  const {issuerKey,credential,status}=bundle
  assert(status)
  assert.equal(issuerKey.kty,'AKP')
  assert.equal(issuerKey.alg,'ML-DSA-65')
  assert.equal(Buffer.from(issuerKey.pub,'base64url').length,1952)
  assert.deepEqual(Object.keys(issuerKey).sort(),['alg','kid','kty','pub'])
  const raw=JSON.stringify(bundle,null,2)
  assert(Buffer.byteLength(raw)<64000)
  assert.deepEqual(readBundle(JSON.parse(raw)),{credential,status})
  assert.throws(()=>readBundle({...bundle,profile:'demo-credential/1'}))
  assert.throws(()=>readBundle({...bundle,issuerKey:{...issuerKey,pub:'A'.repeat(2603)}}))
  assert.throws(()=>readBundle({...bundle,issuerKey:{...issuerKey,priv:'forbidden'}}))
  const [head,sig]=credential.jws.split('..')
  const header=JSON.parse(Buffer.from(head,'base64url').toString())
  assert.deepEqual(header,{alg:'ML-DSA-65',typ:'vc+jwt',kid:issuerKey.kid})
  assert.equal(Buffer.from(sig,'base64url').length,3309)
  const other=Buffer.from(JSON.stringify({...header,alg:'ES256'})).toString('base64url')
  const changed=(sig[0]==='A'?'B':'A')+sig.slice(1)
  for(const jws of [other+'..'+sig,head+'..'+changed,head+'..'+sig.slice(0,86),credential.jws+'=',status.jws]){
    assert.deepEqual(inspect({...credential,jws},status,at()),{signature:false,verdict:'Invalid'})
  }
})
test('exchange · adverse predicate produces signed decline, expired calls blocked',()=>{
  const {r,execute,consent}=scenario(false)
  assert.throws(()=>execute('present','ian',consent,10),/expired/)
  execute('present','ian',consent)
  assert.throws(()=>execute('issue','ada',{},60),/expired/)
  execute('issue','ada')
  assert.equal(r.stage,'declined')
  assert(!r.credential)
  assert(r.decision?.jws)
})
test('exchange · status expiry and withdrawal invalidate continuing input',()=>{
  const {r,execute,consent}=scenario()
  execute('present','ian',consent)
  execute('issue','ada')
  assert.throws(()=>execute('import','ian',{},1440),/fresh/)
  execute('refresh','ada',{},1440)
  execute('import','ian',{},1440)
  execute('withdraw','eli',{},1440)
  assert.deepEqual(inspect(r.credential,r.status,at(1440)),{signature:true,verdict:'Revoked'})
  assert.throws(()=>execute('refresh','ada',{},1440),/Cannot update/)
  assert.equal(inspect(r.credential,r.status,at(7*1440)).verdict,'Expired')
})
