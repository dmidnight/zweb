import {test, expect} from 'bun:test'
import {create,rotate,verify,publicKey,commitment} from './index.ts'
import fixture from '../../crates/identity/fixtures/solo.json' with {type:'json'}

const [a,b,c,d]=[1,2,3,4].map(n=>new Uint8Array(32).fill(n))

test('Native ML-DSA-65 inception and rotation fixture reproduces byte-for-byte',()=>{
  const initial=create(a,b)
  const second=rotate(initial,b,c)
  expect(fixture).toEqual(second)
  const result=verify(fixture,verify(initial).head)
  expect(result.head).toBe('IDZFRl3pCGWlB-nEsMdxeJdmQkH1ORVH2d1mJu_BiAwC')
  expect(result.keys).toEqual([publicKey(a),publicKey(b)])
  expect(result.next).toBe(commitment(c))
  expect(result.document.id).toBe(initial.did)
  expect(result.document.verificationMethod[0].publicKeyJwk).toEqual({kty:'AKP',alg:'ML-DSA-65',pub:publicKey(b)})
  expect(Buffer.from(result.keys[1],'base64url').length).toBe(1952)
  expect(Buffer.from(second.events[1].sig,'base64url').length).toBe(3309)
  expect(result.document.authentication).toEqual([result.did+'#IB9YAzlF8xnD_yhniQ3PdsntMVxfvizAEgnjOlbZnGR8'])
  expect(verify(initial).version).toBe(1)
  expect(verify(rotate(second,c,d),result.head).version).toBe(3)
})

test('committed successor rotates without old seed and cannot reuse keys',()=>{
  const initial=create(a,b)
  expect(()=>create(a,a)).toThrow()
  expect(()=>rotate(initial,a,c)).toThrow()
  expect(()=>rotate(initial,b,a)).toThrow()
  expect(()=>rotate(initial,b,b)).toThrow()
  expect(()=>rotate(rotate(initial,b,c),c,a)).toThrow()
  expect(()=>publicKey(a.slice(1))).toThrow()
  expect(()=>publicKey(new Uint8Array(32))).toThrow()
})

test('pinned head rejects rollback, a conflicting successor and an unrelated identity',()=>{
  const initial=create(a,b)
  const trusted=verify(rotate(initial,b,c)).head
  for(const value of [initial,rotate(initial,b,d),create(c,d)]){
    expect(()=>verify(value,trusted)).toThrow()
  }
})

test('rejects malformed, noncanonical and substituted history',()=>{
  const [icp,rot]=fixture.events
  for(const events of [
    [],[rot],[rot,icp],[icp,icp],[icp,rot,rot],
    [icp,{...rot,raw:rot.raw+' '}],
    [icp,{...rot,raw:rot.raw.replace('"s":"1"','"s":"2","s":"1"')}],
    [icp,{...rot,sig:icp.sig}],
    [{...icp,sig:icp.sig.slice(0,-1)+(icp.sig.endsWith('B')?'A':'B')}],
    [{...icp,sig:'A'.repeat(86)}],
    [{...icp,sig:icp.sig+'='}],
    [{...icp,raw:icp.raw.replace('zweb.solo/1','other/1')}],
    [icp,{...rot,secret:'never include private material'}],
    Array(129).fill(icp)
  ])expect(()=>verify({...fixture,events})).toThrow()
  expect(()=>verify({...fixture,did:create(c,d).did})).toThrow()
  expect(()=>verify({...fixture,profile:'other'})).toThrow()
  expect(()=>verify({...fixture,secret:'unexpected'})).toThrow()
})
