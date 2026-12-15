import {expect,test} from 'bun:test'
import {create,publicKey,rotate,verify} from '../identity/index.ts'
import {hash} from '../kernel/index.ts'
import {sign} from './authority.ts'
import {
  publication,publish,remember,resolve,stored,verifyPublication,verifyStored,type Publication
} from './directory.ts'

const [a,b,c,d]=[1,2,3,4].map(n=>new Uint8Array(32).fill(n))
const initial=create(a,b),{did}=initial
const primary={origin:'https://storage.example',pin:hash('primary')}
const other={origin:'https://independent.example:8443',pin:hash('other')}
const first=publication(initial,a,[primary])
const second=publication(initial,a,[primary,other],first)
const withdrawn=publication(initial,a,[],second)
const gateway='https://gateway.example'

function signed(changes:Record<string,unknown>,key=a,item=first):Publication {
  const body={...item.descriptor.body,...changes}
  return {bundle:item.bundle,descriptor:{body,signature:sign(key,body)}}
}

test('a cold resolver projects only controller-signed public services into the DID document',()=>{
  const result=verifyPublication(second,did)
  expect(result.document).toEqual({...verify(initial).document,service:[
    {id:did+'#dwn-1',type:'DecentralizedWebNode',serviceEndpoint:primary.origin,pin:primary.pin},
    {id:did+'#dwn-2',type:'DecentralizedWebNode',serviceEndpoint:other.origin,pin:other.pin}
  ]})
  expect(result.digest).toBe(hash(second.descriptor))
  expect(result.version).toBe(2)
  expect(second.descriptor.body.previous).toBe(hash(first.descriptor))
  expect(result.services).toEqual([primary,other])
  result.services[0].pin='changed'
  expect(result.publication).toEqual(second)
  result.publication.bundle.events.length=0
  expect(second.bundle.events).toHaveLength(1)
  expect(verifyPublication(withdrawn,did,second).document).toEqual(verify(initial).document)
})

test('strict publication shapes, service pins and expiration are required even with a valid signature',()=>{
  const zero='sha256:'+'0'.repeat(64)
  for(const changes of [
    {profile:'zweb.wallet.services/2'},{head:hash('wrong')},{did:create(c,d).did},
    {devices:[]},{version:0},{version:2},{version:1,previous:hash('unexpected')},
    {version:2,previous:zero},{version:2,previous:'x'},{version:2.1,previous:hash('bad')},
    {version:Number.MAX_SAFE_INTEGER+1,previous:hash('bad')},
    {expires:Date.now()-1},{expires:Date.now()+31*86_400_000},{expires:1.2},
    {services:[primary,primary]},{services:[{...primary,pin:zero}]},
    {services:[{...primary,origin:'https://storage.example/path'}]},
    {services:[{...primary,origin:'http://storage.example'}]},
    {services:[{...primary,token:'private'}]}
  ])expect(()=>verifyPublication(signed(changes),did)).toThrow()
  expect(()=>verifyPublication({...first,authority:[]},did)).toThrow()
  expect(()=>verifyPublication({...first,descriptor:{...first.descriptor,extra:null}},did)).toThrow()
  expect(()=>verifyPublication(first,create(c,d).did)).toThrow()
})

test('a resolver verifies the entire solo history and the final controller signature locally',()=>{
  const newer=rotate(initial,b,c)
  const current=publication(newer,b,[other],second)
  expect(current.descriptor.body.version).toBe(1)
  expect(current.descriptor.body.previous).toBeNull()
  expect(verifyPublication(current,did,second,verify(initial).head).head).toBe(verify(newer).head)
  expect(verifyPublication(current,did).document.verificationMethod[0].publicKeyJwk.pub).toBe(publicKey(b))
  const broken=structuredClone(current)
  broken.bundle.events[0].sig=broken.bundle.events[1].sig
  expect(()=>verifyPublication(broken,did)).toThrow()
  expect(()=>verifyPublication(signed({},a,current),did)).toThrow()
  expect(()=>publication(newer,a,[other])).toThrow()
  expect(()=>verifyPublication(first,did,undefined,verify(newer).head)).toThrow()
  expect(()=>verifyPublication(first,did,current)).toThrow()
  const fork=publication(rotate(initial,b,d),b,[other])
  expect(()=>verifyPublication(fork,did,current)).toThrow()
  expect(()=>publication(fork.bundle,b,[],current)).toThrow()
  const next=publication(newer,b,[primary],current)
  expect(()=>verifyPublication(next,did,second)).toThrow()
  expect(verifyPublication(next,did,current).version).toBe(2)
})

test('persistent checkpoints reject races, equivocation, gaps and replays of superseded endpoints',()=>{
  const data=new Map<string,string>()
  const pins={getItem:(k:string)=>data.get(k)??null,setItem:(k:string,v:string)=>{data.set(k,v)}}
  expect(stored(did,pins)).toBeUndefined()
  remember(first,pins)
  remember(first,pins)
  const conflict=publication(initial,a,[other])
  expect(()=>remember(conflict,pins)).toThrow()
  expect(()=>remember(publication(initial,a,[],conflict),pins)).toThrow()
  expect(()=>remember(withdrawn,pins)).toThrow()
  remember(second,pins)
  expect(()=>remember(first,pins)).toThrow()
  expect(stored(did,pins)).toEqual(second)
  const expired=signed({expires:Date.now()-10_000},a,second)
  data.set([...data.keys()][0],JSON.stringify(expired))
  expect(stored(did,pins)).toEqual(expired)
  expect(()=>verifyPublication(expired,did)).toThrow()
  expect(()=>remember(first,pins)).toThrow()
  const renewal=publication(initial,a,[other],stored(did,pins))
  expect(renewal.descriptor.body.previous).toBe(hash(expired.descriptor))
  remember(renewal,pins)
  expect(stored(did,pins)).toEqual(renewal)
  data.set([...data.keys()][0],JSON.stringify({...first,descriptor:second.descriptor,private:true}))
  expect(()=>stored(did,pins)).toThrow()
  expect(()=>verifyStored(signed({},d),did)).toThrow()
})

async function withGateway(reply:(url:string,init:RequestInit)=>Response,work:()=>Promise<void>) {
  const original=globalThis.fetch
  try {
    globalThis.fetch=(async (url,init)=>reply(String(url),init!)) as typeof fetch
    await work()
  }finally{globalThis.fetch=original}
}

test('only a bare DID crosses the wire for a lookup and the mirror never sees credentials',async()=>{
  const requests:unknown[]=[]
  await withGateway((url,init)=>{
    expect(init).toMatchObject({method:'POST',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store'})
    requests.push([url,JSON.parse(String(init.body))])
    return Response.json({publication:second})
  },async()=>{
    expect((await publish(gateway,second)).publication).toEqual(second)
    expect((await resolve(gateway,did,first)).publication).toEqual(second)
    await expect(resolve('http://remote.example',did)).rejects.toThrow()
    await expect(resolve(gateway,'invalid')).rejects.toThrow()
    await expect(resolve(gateway,did,undefined,AbortSignal.abort())).rejects.toThrow()
    await expect(publish(gateway,{...first,private:1} as Publication)).rejects.toThrow()
  })
  expect(requests).toEqual([
    [gateway+'/api/edge/directory/publish',{publication:second}],
    [gateway+'/api/edge/directory/resolve',{did}]
  ])
})

test('the gateway cannot forge, substitute or silently acknowledge another publication',async()=>{
  await withGateway(()=>Response.json({publication:first}),async()=>{
    await expect(publish(gateway,second)).rejects.toThrow()
    await expect(resolve(gateway,did,second)).rejects.toThrow()
  })
  const forged=structuredClone(first)
  forged.descriptor.body.services[0]=other
  for(const reply of [
    ()=>Response.json({publication:forged}),
    ()=>Response.json({publication:first,untrusted:1}),
    ()=>Response.json({publication:first},{headers:{'content-length':String(4*1024*1024)}}),
    ()=>new Response('{"publication":null,"publication":'+JSON.stringify(first)+'}',{headers:{'content-type':'application/json'}})
  ])await withGateway(reply,async()=>{await expect(resolve(gateway,did)).rejects.toThrow()})
})
