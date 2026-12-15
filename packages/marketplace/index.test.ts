import {test,expect} from 'bun:test'
import {p256} from '@noble/curves/p256'
import {sha256} from '@noble/hashes/sha256'
import {authorize,catalog,discover,verifyOffer,receiptCommitment,type Issuer,type Transport} from './index.ts'
import {bytes} from '../kernel/index.ts'

const b64=(data:Uint8Array)=>Buffer.from(data).toString('base64url')
const sk=p256.utils.randomPrivateKey()
const pk=p256.getPublicKey(sk,false)
const x=b64(pk.slice(1,33)),y=b64(pk.slice(33))
const sign=(data:Uint8Array|string)=>b64(p256.sign(sha256(data),sk).toCompactRawBytes())
const origin='https://issuer.example',realm='issuer-realm'
const key:Issuer['key']={kty:'EC',crv:'P-256',alg:'ES256',use:'sig',x,y,kid:origin+'/api/dcx/jwks#'+b64(sha256(x+'.'+y))}
const beneficiary={id:crypto.randomUUID(),receiver:'ad'.repeat(32)}
const credentialType='EmailReceipt',filter={beneficiary,origin,realm,key,credentialType,maxAmount:'500'}
const stamp=(seconds:number)=>new Date(Date.now()+seconds*1000).toISOString()
const createdAt=stamp(-60)
const offer={beneficiary,origin,realm,key,credentialType,id:crypto.randomUUID(),organization:'Issuer',title:'Receipt',description:'Email challenge',
  status:'active' as const,ratingCount:1,ratingSum:4,amount:'400',createdAt,expiresAt:new Date(Date.parse(createdAt)+30*86400000).toISOString()}
function signed(fields={}) {
  const doc=JSON.parse(JSON.stringify({...offer,...fields}))
  return {...doc,signature:sign(bytes(doc))}
}
const query={node:'http://localhost:4180',token:'x'.repeat(32)}
test('catalog and discovery verify pinned offers, recheck issuer and isolate bearer',async()=>{
  const requests:string[]=[]
  const send:Transport=async(url,opts)=>{
    requests.push(url)
    expect(opts.redirect).toBe('error')
    if(url.startsWith(query.node)){
      expect(new Headers(opts.headers).get('Authorization')).toBe('Bearer '+query.token)
      expect(JSON.parse(String(opts.body))).toEqual({credentialType})
      return Response.json({offers:[signed(),signed(),signed({id:crypto.randomUUID()}),signed({origin:'http://127.0.0.1'})]})
    }
    expect(opts.headers).toBeUndefined()
    return Response.json({offers:[signed({ratingSum:3}),signed({id:crypto.randomUUID()}),signed({id:crypto.randomUUID(),amount:'501'})]})
  }
  const result=await discover(query,filter,send)
  expect(requests).toEqual([query.node+'/api/market/discover',origin+'/api/market/catalog'])
  expect(result.offers).toHaveLength(1)
  expect(result.offers[0].ratingSum).toBe(3)
  expect(await catalog(filter,send)).toHaveLength(2)
})
test('untrusted transport and malformed or stale listings fail closed',async()=>{
  for(const value of [{...signed(),title:'modified'},signed({status:'withdrawn'}),signed({expiresAt:stamp(-2)}),
    signed({credentialType:'SmsReceipt'}),signed({key:{...key,x:y}}),signed({amount:'0500'}),signed({realm:'other'})]){
    expect(()=>verifyOffer(value,filter)).toThrow()
  }
  const send:Transport=async()=>{throw Error('Unexpected network call')}
  await expect(discover({...query,node:'https://issuer.example'},filter,send)).rejects.toThrow('Invalid pinned origin')
  await expect(catalog({...filter,origin:'http://example.com'},send)).rejects.toThrow('Invalid pinned origin')
})
const subject='urn:sha256:subject',id=crypto.randomUUID()
const opening=b64(crypto.getRandomValues(new Uint8Array(32)))
const commitment=receiptCommitment(credentialType,'a@example.org',opening)
const evidence={channel:credentialType,commitment,verifiedAt:stamp(-70)}
const policy={beneficiary,origin,key,realm,credentialType,offerId:offer.id,subject,agent:'machine:abc',
  resource:'case:123',action:'case.act',maxAgeSeconds:300,commitment}
const grant=async()=>({...policy,revoked:false,expiresAt:stamp(10)})
const statusUrl=origin+'/api/market/status/'+id
const status:Transport=async url=>{
  expect(url).toBe(statusUrl)
  return Response.json({id,revoked:false})
}
function jwt(fields={}) {
  const head={alg:'ES256',typ:'vc+jwt',kid:key.kid}
  const claims={type:['VerifiableCredential',credentialType],issuer:origin,id:'urn:uuid:'+id,
    validFrom:stamp(-60),validUntil:stamp(600),credentialStatus:{type:'MarketStatus',id:statusUrl},
    credentialSubject:{beneficiary,id:subject,realm,offerId:offer.id,evidence},...fields}
  const message=b64(bytes(head))+'.'+b64(bytes(claims))
  return message+'.'+sign(message)
}
test('agent action requires pinned subject, evidence, live status and current scoped delegation',async()=>{
  expect((await authorize(jwt(),policy,grant,status)).id).toBe(id)
  for(const change of [{subject:'other'},{realm:'other'},{offerId:'other'},{maxAgeSeconds:30},
    {commitment:receiptCommitment(credentialType,'b@example.org',opening)},{action:'other'},{resource:'case:456'},{agent:'other'}]){
    await expect(authorize(jwt(),{...policy,...change},grant,status)).rejects.toThrow()
  }
  await expect(authorize(jwt(),policy,async()=>null,status)).rejects.toThrow()
  await expect(authorize(jwt(),policy,async()=>({...await grant(),revoked:true}),status)).rejects.toThrow()
  await expect(authorize(jwt(),policy,async()=>({...await grant(),expiresAt:stamp(-1)}),status)).rejects.toThrow()
  for(const result of [{id,revoked:true},{id:'other',revoked:false},{id}]){
    await expect(authorize(jwt(),policy,grant,async()=>Response.json(result))).rejects.toThrow()
  }
})
test('invalid signature, untrusted status URL or stale credential never cause a status lookup',async()=>{
  let calls=0
  for(const doc of [jwt()+'x',jwt({validUntil:stamp(-10)}),jwt({credentialStatus:{type:'MarketStatus',id:'http://localhost'}})]){
    await expect(authorize(doc,policy,grant,async()=>{calls++;return Response.json({})})).rejects.toThrow()
  }
  expect(calls).toBe(0)
})

const ageIssuer='sha256:'+'ab'.repeat(32)
const otherPin='sha256:'+'cd'.repeat(32)
test('age discovery pins both the marketplace and age issuer before accepting offers',async()=>{
  const credentialType='AgeAtLeast18'
  const f={...filter,credentialType,ageIssuer}
  const listed=signed({credentialType,ageIssuer})
  const wrong=signed({credentialType,ageIssuer:otherPin})
  const send:Transport=async()=>Response.json({offers:[listed]})
  expect((await discover(query,f,send)).offers).toEqual([listed])
  for(const ageIssuer of [undefined,'sha256:abc',otherPin.toUpperCase()]){
    await expect(discover(query,{...f,ageIssuer},send)).rejects.toThrow()
  }
  for(const doc of [wrong,signed({credentialType}),signed({credentialType:'AgeAtLeast21',ageIssuer})]){
    expect(()=>verifyOffer(doc,f)).toThrow()
  }
  expect(()=>verifyOffer(signed({ageIssuer}),filter)).toThrow()
  expect(()=>verifyOffer(signed(),{...filter,ageIssuer})).toThrow()
  await expect(catalog({...filter,credentialType:'AgeAtLeast20'},send)).rejects.toThrow()
  const changed:Transport=async url=>Response.json({offers:[url.startsWith(origin)?wrong:listed]})
  expect((await discover(query,f,changed)).offers).toEqual([])
})
test('age capabilities require exact signed predicate, issuer and verification freshness',async()=>{
  for(const age of [18,21,25,65]){
    const credentialType='AgeAtLeast'+age
    const p={...policy,commitment:undefined,ageIssuer,credentialType}
    const proof={method:'zweb.age.cl.v1',age,issuerPin:ageIssuer,verifiedAt:stamp(-70)}
    const issue=(evidence:unknown)=>jwt({type:['VerifiableCredential',credentialType],
      credentialSubject:{beneficiary,id:subject,realm,offerId:offer.id,evidence}})
    expect((await authorize(issue(proof),p,grant,status)).id).toBe(id)
    for(const change of [{ageIssuer:undefined},{ageIssuer:otherPin},{commitment}]){
      await expect(authorize(issue(proof),{...p,...change},grant,status)).rejects.toThrow()
    }
    for(const change of [{method:'manual'},{age:age+1},{age:String(age)},{issuerPin:otherPin},
      {verifiedAt:stamp(-700)},{verifiedAt:stamp(120)},{birthDate:'1991-01-01'}]){
      await expect(authorize(issue({...proof,...change}),p,grant,status)).rejects.toThrow()
    }
    await expect(authorize(issue(null),p,grant,status)).rejects.toThrow()
  }
  await expect(authorize(jwt(),{...policy,ageIssuer},grant,status)).rejects.toThrow()
})

test('paid beneficiaries are independently pinned during discovery and re-confirmation',async()=>{
  const free={...filter,maxAmount:'0',beneficiary:undefined}
  expect(verifyOffer(signed({amount:'0',beneficiary:undefined}),free).amount).toBe('0')
  expect(()=>verifyOffer(signed({amount:'0'}),free)).toThrow()
  expect(()=>verifyOffer(signed({beneficiary:undefined}),filter)).toThrow()
  expect(()=>verifyOffer(signed(),free)).toThrow()
  const changed={...beneficiary,receiver:'ff'.repeat(32)}
  for(const invalid of [changed,{...beneficiary,id:crypto.randomUUID()},{...beneficiary,extra:'unexpected'},
    {...beneficiary,receiver:'AD'.repeat(32)},null,undefined]){
    expect(()=>verifyOffer(signed({beneficiary:invalid}),filter)).toThrow()
  }
  await expect(catalog({...filter,beneficiary:undefined},async()=>{throw Error('unexpected request')})).rejects.toThrow('beneficiary')
  const send:Transport=async url=>Response.json({offers:[url.startsWith(origin)?signed({beneficiary:changed}):signed()]})
  expect((await discover(query,filter,send)).offers).toEqual([])
})
test('beneficiary substitution is rejected before a live status lookup',async()=>{
  const free=jwt({credentialSubject:{id:subject,realm,offerId:offer.id,evidence}})
  const freePolicy={...policy,beneficiary:undefined}
  const untouched:Transport=async()=>{throw Error('unexpected request')}
  await expect(authorize(free,policy,grant,untouched)).rejects.toThrow('beneficiary')
  await expect(authorize(jwt(),freePolicy,grant,untouched)).rejects.toThrow('beneficiary')
  expect((await authorize(free,freePolicy,grant,status)).id).toBe(id)
  for(const changed of [{...beneficiary,id:crypto.randomUUID()},{...beneficiary,receiver:'11'.repeat(32)}]){
    await expect(authorize(jwt(),{...policy,beneficiary:changed},grant,untouched)).rejects.toThrow('beneficiary')
  }
})
