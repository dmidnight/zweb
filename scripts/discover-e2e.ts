// Run by market-e2e.ts against two independently provisioned local authorities.
// Pin the issuer's key from the known harness URL, never from a discovery result.
import assert from 'node:assert/strict'
import {discover,type Filter,type Beneficiary,type Transport} from '../packages/marketplace/index.ts'

export async function checkDiscovery(node:string,token:string,origin:string,
  {realm,credentialType,amount}:{realm:string,credentialType:string,amount:string},offerId:string,beneficiary:Beneficiary) {
  assert.notEqual(node,origin)
  const response=await fetch(origin+'/api/dcx/jwks',{redirect:'error'})
  assert.equal(response.status,200)
  const {keys}=await response.json() as {keys:Filter['key'][]}
  assert.equal(keys.length,1)
  const policy:Filter={beneficiary,origin,realm,credentialType,maxAmount:amount,key:keys[0]}
  const wrong=(token[0]==='0'?'1':'0')+token.slice(1)
  const search=node+'/api/market/discover'
  const catalog=origin+'/api/market/catalog'
  for(const authorization of ['', 'Bearer '+wrong]) {
    const res=await fetch(search,{method:'POST',redirect:'error',
      headers:{'Content-Type':'application/json',Authorization:authorization},
      body:JSON.stringify({credentialType})})
    assert.ok(res.status===401||res.status===403,'Unauthenticated agent request was not rejected')
  }
  const requests:string[]=[]
  const transport:Transport=async(url,options)=>{
    assert.ok(url===search||url===catalog,'Agent attempted to contact an unknown provider')
    const headers=new Headers(options.headers)
    assert.equal(options.redirect,'error')
    assert.equal(options.credentials,'omit')
    if(url===search) {
      assert.ok(headers.get('authorization')==='Bearer '+token)
      assert.deepEqual(JSON.parse(String(options.body)),{credentialType})
    } else {
      assert.ok(!headers.has('authorization'),'Resolver token leaked to the issuer')
    }
    requests.push(url)
    return fetch(url,options)
  }
  const result=await discover({node,token},policy,transport)
  assert.deepEqual(requests,[search,catalog])
  assert.deepEqual(result.offers.map(offer=>offer.id),[offerId])
  assert.equal(result.offers[0].amount,amount)
  assert.deepEqual(result.offers[0].beneficiary,beneficiary)
  assert.ok(BigInt(amount)>0n)
  requests.length=0
  const wrongVault=await discover({node,token},{...policy,beneficiary:{...beneficiary,id:crypto.randomUUID()}},transport)
  assert.deepEqual(wrongVault.offers,[])
  assert.deepEqual(requests,[search])
  requests.length=0
  const maxAmount=(BigInt(amount)-1n).toString()
  const under=await discover({node,token},{...policy,maxAmount,beneficiary:maxAmount==='0'?undefined:beneficiary},transport)
  assert.deepEqual(under.offers,[])
  assert.deepEqual(requests,[search])
  console.log('Verified agent authorization, signed peer discovery, issuer confirmation, vault pin and price ceiling.')
}
