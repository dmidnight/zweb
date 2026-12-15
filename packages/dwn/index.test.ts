import {fixtureSigner} from '../../scripts/fixture-signature.ts'
import {createHash} from 'node:crypto'
import {test,expect} from 'bun:test'
import {deliveryProvider,fanout,recordID,verifyReceipt,type Provider,type RecordItem} from './index.ts'

test('ciphertext IDs hash exactly the decoded bytes and require canonical unpadded base64url',()=>{
 for(const n of [48,49,50,524288]){
  const raw=Buffer.alloc(n,0xfb)
  const canonical=raw.toString('base64url')
  expect(recordID(canonical)).toBe('sha256:'+createHash('sha256').update(raw).digest('hex'))
  for(const bad of [canonical+'=',canonical+'\n',raw.toString('base64')])expect(()=>recordID(bad)).toThrow()
 }
 // Nonzero padding bits encode the same bytes as AA and AAA.
 for(const bad of ['', 'A', 'AB', 'AAB',Buffer.alloc(524289).toString('base64url')])expect(()=>recordID(bad)).toThrow()
})

async function provider(origin:string):Promise<Provider>{
 const signer=fixtureSigner()
 const publicKeyJwk={kty:'AKP',alg:'ML-DSA-65',pub:signer.publicKey} as const
 return {origin,account:'tenant',publicKeyJwk,async write(ciphertext){
  const row={id:recordID(ciphertext),seq:1,createdAt:new Date().toISOString(),bytes:Buffer.from(ciphertext,'base64url').length,deleted:false}
  const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',origin,account:'tenant',at:row.createdAt,...row}
  return {...row,receipt:{publicKeyJwk,body,signature:signer.sign(body)}}
 }}
}
test('fan-out credits distinct pinned signature receipts and reports partial success',async()=>{
 const ciphertext=Buffer.alloc(64).toString('base64url')
 const a=await provider('https://a.example'),b=await provider('https://b.example'),c=await provider('https://c.example')
 const receipt=await a.write(ciphertext,new AbortController().signal)
 await verifyReceipt(receipt,a)
 await expect(verifyReceipt({...receipt,seq:2},a)).rejects.toThrow()
 await expect(verifyReceipt(receipt,{...a,account:'another'})).rejects.toThrow()
 await expect(verifyReceipt(receipt,{...a,publicKeyJwk:b.publicKeyJwk})).rejects.toThrow()
 await expect(fanout(ciphertext,[a,a],2)).rejects.toThrow()
 const liar={...c,write:a.write}
 const r=await fanout(ciphertext,[a,b,liar],2)
 expect(r.met).toBe(true)
 expect(r.receipts).toHaveLength(2)
 expect(r.failed).toEqual([c.origin])
 expect((await fanout(ciphertext,[a,b,liar],3)).met).toBe(false)
 const grant={...a,id:receipt.id,bytes:64,token:Buffer.alloc(32).toString('base64url'),expiresAt:new Date(0).toISOString()}
 expect(()=>deliveryProvider(b,grant)).toThrow()
 await expect(deliveryProvider(a,grant).write(ciphertext,new AbortController().signal)).rejects.toThrow()
})
test('receipt verification rejects altered or non-ML-DSA data even when the scope repeats it',async()=>{
 const p=await provider('https://storage.example')
 const item=await p.write(Buffer.alloc(64,7).toString('base64url'),new AbortController().signal)
 const {signature,publicKeyJwk,body}=item.receipt
 expect(Buffer.from(signature,'base64url')).toHaveLength(3309)
 expect(Buffer.from(publicKeyJwk.pub,'base64url')).toHaveLength(1952)
 for(const raw of [
   {kty:'EC',crv:'P-256',x:Buffer.alloc(32,2).toString('base64url'),y:Buffer.alloc(32,3).toString('base64url')},
   {...publicKeyJwk,alg:'ES256'},
   {...publicKeyJwk,priv:'secret'},
   {...publicKeyJwk,pub:publicKeyJwk.pub.slice(1)},
   {...publicKeyJwk,pub:Buffer.alloc(1952).toString('base64url')}
 ]){
   const key=raw as Provider['publicKeyJwk']
   const bad={...item,receipt:{...item.receipt,publicKeyJwk:key}}
   await expect(verifyReceipt(bad,{...p,publicKeyJwk:key})).rejects.toThrow()
 }
 for(const edited of [
   {...item.receipt,signature:Buffer.alloc(64).toString('base64url')},
   {...item.receipt,signature:(signature[0]==='A'?'B':'A')+signature.slice(1)},
   {...item.receipt,body:{...body,at:'2026-05-18T12:00:00Z'}},
   {...item.receipt,body:{...body,extra:true}}
 ])await expect(verifyReceipt({...item,receipt:edited},p)).rejects.toThrow()
})
