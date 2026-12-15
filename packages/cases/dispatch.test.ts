import assert from 'node:assert/strict'
import {test} from 'bun:test'
import {hash,keypair} from '../kernel/index.ts'
import {apply as issue,initial,type Definition} from './index.ts'
import {afterApply,apply,type Dispatch} from './dispatch.ts'

test('a delivery route pins a canonical ML-DSA-65 public key and verifies the provider receipt',()=>{
  const provider=keypair()
  const owner={kind:'person',id:'owner',controller:'one',roles:['owner']}
  const worker={kind:'system',id:'worker',controller:'two',roles:['runner'],
    scope:{caseIds:['case'],actions:['dispatch.claim','dispatch.release','dispatch.receipt']}}
  const route={type:'dispatch.route',kind:'deliver',url:'https://provider.invalid/send',publicKey:provider.publicKey}
  const definition:Definition={profile:'process/1',object:'notification',actions:[
    {id:'approve',kind:'person',role:'owner',evidence:['memo'],requires:[],independentOf:[],effect:route.kind}
  ]}
  const dispatch:Dispatch={realm:'test',outbox:[],routes:[]}
  const state={cases:initial(),dispatch}
  const context={id:'route',now:'2026-12-15T00:00:00Z',policy:'policy',hash,actor:owner,actors:[owner,worker],definitions:[definition]}
  for(const invalid of [{priv:'secret'},{kid:'extra'},{pub:'bad'}]){
    const publicKey={...route.publicKey,...invalid}
    assert.throws(()=>apply(state,{...route,publicKey},context),/public ML-DSA-65/)
  }
  assert.equal(dispatch.routes.length,0)
  apply(state,route,context)
  issue(state.cases,{type:'case.open',title:'Send notification',process:definition.object,caseId:'case'},context)
  const approve={type:'case.act',action:'approve',revision:1,caseId:'case',evidence:'Authorized delivery'}
  const signer={...context,id:'approval'}
  issue(state.cases,approve,signer)
  afterApply(state,approve,signer)
  const row=dispatch.outbox[0]
  const ref={caseId:row.caseId,effectId:row.effectId}
  const runner={...context,actor:worker}
  apply(state,{type:'dispatch.claim',...ref},{...runner,id:'claim'})
  apply(state,{type:'dispatch.release',...ref,fence:row.fence},{...runner,id:'release'})
  const body={operation:row.operation,digest:hash(row.payload),outcome:'confirmed',reference:'delivery'}
  const receipt={...body,signature:provider.sign(body)}
  const submit=(record:typeof receipt)=>apply(state,{...ref,type:'dispatch.receipt',receipt:record,fence:row.fence},{...runner,id:'confirm'})
  for(const bad of [{reference:'changed'},{signature:receipt.signature.slice(1)},{signature:keypair().sign(body)}]){
    assert.throws(()=>submit({...receipt,...bad}),/signature mismatch/)
    assert.equal(row.status,'sent')
  }
  submit(receipt)
  assert.equal(row.status,'confirmed')
})
