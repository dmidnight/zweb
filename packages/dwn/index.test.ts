import {test,expect} from 'bun:test'
import {decryptFile,deliveryProvider,encryptFile,fileLimit,fanout,recordID,verifyReceipt,type Provider,type RecordItem} from './index.ts'

const phrase='a fake password for tests'
test('file envelope authenticates name, contents, key, header and record id',async()=>{
 const bytes=Uint8Array.of(0,1,2,255)
 const name='Test ☀.pdf'
 const cipher=await encryptFile(name,bytes,phrase)
 const id=recordID(cipher)
 expect(await decryptFile(id,cipher,phrase)).toEqual({name,bytes})
 expect(await encryptFile(name,bytes,phrase)).not.toBe(cipher)
 await expect(decryptFile(id,cipher,phrase+'!')).rejects.toThrow()
 const changed=cipher.slice(0,-3)+(cipher.at(-3)==='A'?'B':'A')+cipher.slice(-2)
 await expect(decryptFile(id,changed,phrase)).rejects.toThrow()
 await expect(decryptFile(recordID(changed),changed,phrase)).rejects.toThrow()
 await expect(encryptFile('../secret',bytes,phrase)).rejects.toThrow()
 await expect(encryptFile(name,new Uint8Array(fileLimit+1),phrase)).rejects.toThrow()
 await expect(encryptFile(name,bytes,'short')).rejects.toThrow()
 const full=await encryptFile(name,new Uint8Array(fileLimit),phrase)
 expect((await decryptFile(recordID(full),full,phrase)).bytes.length).toBe(fileLimit)
})
async function provider(origin:string):Promise<Provider>{
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])
 const publicKeyJwk=await crypto.subtle.exportKey('jwk',pair.publicKey)
 return {origin,account:'tenant',publicKeyJwk,async write(ciphertext){
  const row={id:recordID(ciphertext),seq:1,createdAt:new Date().toISOString(),bytes:Buffer.from(ciphertext,'base64url').length,deleted:false}
  const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',origin,account:'tenant',at:row.createdAt,...row}
  const input=new TextEncoder().encode(JSON.stringify(body,Object.keys(body).sort()))
  const raw=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,input)
  return {...row,receipt:{publicKeyJwk,body,signature:Buffer.from(raw).toString('base64url')}}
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
