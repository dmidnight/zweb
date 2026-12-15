import {test, expect} from 'bun:test'
import {create,rotate,verify,publicKey,commitment} from './index.ts'
import fixture from '../../crates/identity/fixtures/keripy.json' with {type:'json'}

const [a,b,c,d]=[1,2,3,4].map(n=>new Uint8Array(32).fill(n))

test('KERIpy inception and rotation fixture reproduces byte-for-byte',()=>{
  const initial=create(a,b)
  const second=rotate(initial,b,c)
  expect(fixture).toEqual(second)
  const result=verify(fixture,verify(initial).head)
  expect(result.head).toBe('IMNLya3M7pywGdRLEIp-VC2S4DYW_4BDDqedOBLtyHN4')
  expect(result.keys).toEqual([publicKey(a),publicKey(b)])
  expect(result.next).toBe(commitment(c))
  expect(result.document.id).toBe(initial.did)
  expect(result.document.verificationMethod[0].publicKeyJwk.x).toBe(publicKey(b))
  expect(result.document.authentication).toEqual([result.did+'#DIE5dw6ofRdfVqNUZsNMfszLjYqRtO43ol32D1uPybOU'])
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
    [{...icp,sig:icp.sig.slice(0,-1)+'B'}],
    [icp,{...rot,secret:'never include private material'}],
    Array(1025).fill(icp)
  ])expect(()=>verify({...fixture,events})).toThrow()
  expect(()=>verify({...fixture,did:create(c,d).did})).toThrow()
  expect(()=>verify({...fixture,profile:'other'})).toThrow()
  expect(()=>verify({...fixture,secret:'unexpected'})).toThrow()
})
