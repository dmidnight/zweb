import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {create,rotate} from '../identity/index.ts'
import {hash} from '../kernel/index.ts'
import {
  admin,advance,decode,deviceKey,encode,genesis,sign,validateServices,validOrigin,verify,verifyAuthority,
  type Authority,type Device,type Policy,type Service
} from './authority.ts'

// Deterministic keys for the matching Rust verifier fixture.
const seed=(id:number)=>new Uint8Array(32).fill(id)
const controller=seed(1),successor=seed(2),first=seed(3),second=seed(4),third=seed(5)
const bundle=create(controller,successor)
const owner=admin(deviceKey(first)),phone=admin(deviceKey(second))
const reader:Device={key:deviceKey(third),rights:['read']}
const original=genesis(bundle,controller,[owner])
const service=(n:number):Service=>({origin:'https://dwn'+n+'.example',pin:hash(['provider',n])})
const linked=advance(original,first,{devices:[owner,phone,reader],services:[service(1)]})

test('portable authority verifies from inception with canonical cross-language event bytes',()=>{
  const verified=verifyAuthority(JSON.parse(JSON.stringify(original)))
  assert.equal(verified.policy.did,'did:zweb:solo:IE238Ix_9DS5zdG3fZdn88jgZGkNACMbD7Ae3n6_WUvy')
  assert.equal(verified.digest,'sha256:052b86eb10e3c34b3e37c2cc34e334b930c12cab87494bd6b05e9c116412eaa2')
  assert.equal(verified.policy.seq,0)
  assert.equal(verified.policy.previous,null)
  assert.equal(verifyAuthority(linked,original).policy.previous,verified.digest)
  assert.equal(verifyAuthority(linked,linked).document.service,undefined)
  const body={b:{d:2,c:3},a:1}
  const signature=sign(first,body)
  assert(verify(owner.key,{a:1,b:{c:3,d:2}},signature))
  assert(!verify(phone.key,body,signature))
  assert(!verify(owner.key,{b:{d:2,c:4},a:1},signature))
  assert(!verify(owner.key,body,signature+'='))
})

test('device authorization depends on the preceding approved roster and retains revocation',()=>{
  assert.throws(()=>genesis(bundle,first,[owner]),/controller/)
  assert.throws(()=>advance(linked,third,{devices:[owner,phone,admin(reader.key)]}),/authorize/)
  assert.throws(()=>advance(linked,controller,{devices:[phone]}),/authorize/)
  // A newly enrolled administrator can independently remove the enrolling one.
  const lost=advance(linked,second,{devices:[phone,reader]})
  assert.throws(()=>advance(lost,first,{devices:[owner,phone]}),/authorize/)
  assert.throws(()=>advance(lost,second,{devices:[owner,phone]}),/retired/)
  assert.throws(()=>advance(lost,second,{devices:[reader]}),/administrator/)
  const replacement=admin(deviceKey(seed(6)))
  const next=advance(lost,second,{devices:[phone,reader,replacement]})
  assert.deepEqual(verifyAuthority(next,linked).policy.devices,[phone,reader,replacement])
  assert.throws(()=>verifyAuthority(linked,next),/Rollback/)
  const fork=advance(linked,first,{devices:[owner]})
  assert.throws(()=>verifyAuthority(advance(fork,first,{services:[]}),lost),/conflicting/)
})

test('only a verified successor can reset the policy epoch and resolve a device fork',()=>{
  const successorBundle=rotate(bundle,successor,seed(7))
  const newEpoch=genesis(successorBundle,successor,[phone])
  assert.equal(verifyAuthority(newEpoch,linked).policy.seq,0)
  assert.throws(()=>genesis(successorBundle,controller,[owner]),/controller/)
  assert.throws(()=>verifyAuthority(original,newEpoch),/rollback/)
  const fork=genesis(rotate(bundle,successor,seed(8)),successor,[owner])
  assert.throws(()=>verifyAuthority(fork,newEpoch),/conflicting/)
  const different=genesis(create(successor,seed(9)),successor,[phone])
  assert.throws(()=>verifyAuthority(different,original),/Different DID/)
  // An identical solo head never bypasses either history's signature check.
  const corrupted=structuredClone(original)
  corrupted.bundle.events[0].sig=linked.events[1].signature
  assert.throws(()=>verifyAuthority(linked,corrupted),/event signature/)
  assert.throws(()=>verifyAuthority(corrupted,original),/event signature/)
  assert.throws(()=>verifyAuthority({...linked,bundle:successorBundle}),/head/)
  for(const prohibited of [controller,successor,seed(7)]) {
    assert.throws(()=>genesis(successorBundle,successor,[admin(deviceKey(prohibited))]),/distinct/)
  }
})

test('unknown fields, stale or reordered links and fully signed malformed bodies fail closed',()=>{
  const event=linked.events[1]
  const changed=(changes:Partial<Policy>)=>{
    const body={...event.body,...changes}
    return {...linked,events:[original.events[0],{body,signature:sign(first,body)}]}
  }
  for(const invalid of [
    null,{}, {...linked,account:'server'}, {...original,events:[]},
    {...linked,events:[...linked.events].reverse()}, {...linked,events:[...linked.events,event]},
    {...linked,events:[original.events[0],{...event,unknown:true}]},
    {...linked,events:[original.events[0],{...event,signature:original.events[0].signature}]},
    {...original,events:Array(65).fill(original.events[0])},
    changed({previous:null}), changed({seq:2}), changed({did:'did:other:1'}),
    changed({head:'bad'}), changed({devices:[owner,owner]}),
    changed({services:[service(1),service(1)]}),
    changed({profile:'unknown'} as unknown as Partial<Policy>),
    changed({forbidden:true} as Partial<Policy>),
  ])assert.throws(()=>verifyAuthority(invalid))
  for(const device of [
    {key:phone.key,rights:[]}, {key:phone.key,rights:['admin']},
    {key:phone.key,rights:['read','read']}, {key:phone.key,rights:['delete','write']},
    {key:phone.key,rights:['read','mint']}, {key:phone.key+'=',rights:['read']},
    {key:encode(new Uint8Array(1952)),rights:['write']}, {...reader,admin:true}
  ])assert.throws(()=>verifyAuthority(changed({devices:[owner,device as Device]})))
  assert.throws(()=>verifyAuthority(changed({devices:Array(17).fill(owner)})),/sixteen/)
  const prior:Authority=structuredClone(original)
  prior.events[0].signature=event.signature
  assert.throws(()=>verifyAuthority(linked,prior),/signature/)
})

test('private histories cannot be disclosed by a roster visibility change',()=>{
  assert.throws(()=>advance(original,first,{visibility:'public'}),/private/)
  const openly=genesis(bundle,controller,[owner],[service(1)],'public')
  assert.deepEqual(verifyAuthority(openly).document.service,[{
    id:bundle.did+'#dwn-1',type:'DecentralizedWebNode',
    serviceEndpoint:service(1).origin,pin:service(1).pin
  }])
  const hidden=advance(openly,first,{visibility:'private'})
  assert(!Object.hasOwn(verifyAuthority(hidden).document,'service'))
  assert.throws(()=>advance(hidden,first,{visibility:'public'}),/private/)
})

test('service origins and pinned identities must be exact and independently unique',()=>{
  for(const origin of ['https://node.example','https://xn--bcher-kva.example:8080','http://localhost',
    'http://localhost:8180','https://127.0.0.1','https://[2001:db8::1]:5000'])assert(validOrigin(origin),origin)
  for(const origin of ['','file:///tmp','http://127.0.0.1','http://localhost.example',
    'http://localhost/','https://node.example:443','https://node.example:0',
    'https://node.example?x','https://node.example/x','https://node.example#anchor',
    'https://node.example.','https://NODE.example','https://user@node.example',
    'https://node_.example','https://-node.example','https://'+'n'.repeat(64)+'.example',
    'https://bücher.example','https://node.example:4096/'])assert(!validOrigin(origin),origin)
  validateServices(Array.from({length:8},(_,i)=>service(i)))
  for(const invalid of [
    Array.from({length:9},(_,i)=>service(i)),[service(0),{...service(1),pin:service(0).pin}],
    [service(0),{...service(1),origin:service(0).origin}],[{...service(0),extra:1}],
    ...['','sha256:'+'0'.repeat(64),'sha256:'+'A'.repeat(64)].map(pin=>[{...service(0),pin}])
  ])assert.throws(()=>validateServices(invalid))
})

test('canonical binary codec accepts long envelopes but rejects aliases and padding',()=>{
  const raw=new Uint8Array(2*1024*1024+1).fill(251)
  assert(decode(encode(raw),raw.length).every(byte=>byte===251))
  assert.deepEqual(decode('_w',1),Uint8Array.of(255))
  for(const alias of ['_x','_w=','/w','_w\n','_',''])assert.throws(()=>decode(alias,1))
})
