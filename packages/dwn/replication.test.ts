import {test,expect} from 'bun:test'
import {recordID} from './index.ts'
import {recoverReplicas,type Download,type Reader} from './replication.ts'

const ciphertext=Buffer.alloc(64,3).toString('base64url')
const id=recordID(ciphertext)
async function fixture(origin:string) {
  const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])
  const publicKeyJwk=await crypto.subtle.exportKey('jwk',keys.publicKey)
  const createdAt=new Date().toISOString()
  const item={id,seq:1,bytes:64,createdAt,deleted:false}
  const body:Download['receipt']['body']={...item,origin,account:'owner',profile:'zweb.storage/1',at:createdAt}
  const message=new TextEncoder().encode(JSON.stringify(body,Object.keys(body).sort()))
  const signature=Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keys.privateKey,message)).toString('base64url')
  const row={...item,ciphertext,receipt:{body,signature,publicKeyJwk}}
  const reader:Reader={origin,account:'owner',publicKeyJwk,read:async()=>row}
  return {reader,row}
}

test('replica reads authenticate ciphertext, tenant, key and signed row independently',async()=>{
  const a=await fixture('https://a.example')
  const b=await fixture('https://b.example')
  const readers=[a.reader,b.reader]
  expect((await recoverReplicas(id,readers,2)).receipts).toHaveLength(2)
  const bad:Reader[]=[
    {...a.reader,account:'other'},
    {...a.reader,read:b.reader.read},
    {...a.reader,read:async()=>({...a.row,deleted:true})},
    {...a.reader,read:async()=>({...a.row,ciphertext:Buffer.alloc(64,4).toString('base64url')})},
    {...a.reader,read:async()=>({...a.row,receipt:{...a.row.receipt,signature:'bad'}})}
  ]
  for(const broken of bad){
    const pair=[broken,b.reader]
    await expect(recoverReplicas(id,pair,2)).rejects.toThrow('Insufficient')
    const result=await recoverReplicas(id,pair,1)
    expect(result.receipts).toEqual([b.row.receipt])
    expect(result.failed).toEqual([a.reader.origin])
  }
})
test('a hung reader cannot block recovery and aliases cannot inflate the quorum',async()=>{
  const {reader}=await fixture('https://primary.example')
  const b=await fixture('https://mirror.example')
  await expect(recoverReplicas(id,[reader,{...reader,origin:b.reader.origin}],2)).rejects.toThrow('distinct')
  await expect(recoverReplicas(id,[reader,{...b.reader,origin:reader.origin}],2)).rejects.toThrow('distinct')
  let aborted=false
  const hung:Reader={...b.reader,read:(_,signal)=>new Promise((_,reject)=>{
    signal.addEventListener('abort',()=>{aborted=true;reject(Error('offline'))})
  })}
  expect((await recoverReplicas(id,[reader,hung],1,100)).failed).toEqual([hung.origin])
  expect(aborted).toBeTrue()
})
