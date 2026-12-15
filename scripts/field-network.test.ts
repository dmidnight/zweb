import {test,expect} from 'bun:test'
import {create,rotate,verify} from '../packages/identity/index.ts'
import {continuity,plan,replies} from './field-network.ts'

const seed=(n:number)=>new Uint8Array(32).fill(n)
const first=create(seed(1),seed(2)), next=rotate(first,seed(2),seed(3))
const address=(letter:string)=>'/ip4/192.0.2.1/tcp/4001/p2p/'+letter.repeat(46)
const request={overlay:'main',did:first.did,head:verify(first).head,seeds:[address('a'),address('b')]}
const later={...request,head:verify(next).head,seeds:[address('c'),address('d')]}
const p=plan(request),q=plan(later)
const routes=p.targets.map(t=>({seedPeer:t.peer,matchingReplies:1}))
const response={overlay:'main',did:first.did,head:p.head,routes,freshness:'unknown'}
const baseline={profile:'zweb.network-field/1',stage:'baseline',started:1,finished:2,verifier:'sha256:'+'f'.repeat(64),plan:request,reply:response}

test('preflight requires explicit distinct IP routes',()=>{
  expect(()=>plan({...request,seeds:[address('a'),address('a')]})).toThrow()
  expect(()=>plan({...request,seeds:[address('a'),address('c').replace('tcp','udp')]})).toThrow()
  expect(()=>plan({...request,privateKey:'bad'})).toThrow()
})
test('preflight accepts only native solo IDs and canonical digest encodings',()=>{
  expect(()=>plan({...request,did:first.did.replace('did:zweb:solo:','did:example:')})).toThrow()
  expect(()=>plan({...request,did:'did:zweb:solo:IQ'+request.head.slice(2)})).toThrow()
  expect(()=>plan({...request,head:'IQ'+request.head.slice(2)})).toThrow()
})
test('each cold result must attest the intended peer and exact pinned head',()=>{
  expect(replies(p,response)).toEqual(routes)
  for(const bad of [{head:q.head},{routes:routes.slice(1)},{routes:[...routes].reverse()},
    {routes:[routes[0],{...routes[1],matchingReplies:0}]},{freshness:'verified'}]){
    expect(()=>replies(p,{...response,...bad})).toThrow()
  }
})
test('outage drill requires a verified rotation with disjoint seeds',()=>{
  continuity(q,baseline,next,3)
  expect(()=>continuity(q,baseline,first,3)).toThrow()
  expect(()=>continuity(q,baseline,next,1)).toThrow()
  expect(()=>continuity(p,baseline,first,3)).toThrow()
  expect(()=>continuity(q,{...baseline,stage:'rotated'},next,3)).toThrow()
  expect(()=>continuity(plan({...later,seeds:[address('a'),address('c')]}),baseline,next,3)).toThrow()
  const alternate=rotate(first,seed(2),seed(4))
  expect(()=>continuity(q,baseline,alternate,3)).toThrow()
})
