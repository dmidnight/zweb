import {test,expect} from 'bun:test'
import {openEntry,sealEntry,type Entry} from './client-vault.ts'
import {encryptFile,recordID,type RecordItem} from './index.ts'

const secret=crypto.randomUUID()
async function sign(ciphertext:string){
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
 const publicKeyJwk=await crypto.subtle.exportKey('jwk',key.publicKey)
 const scope={origin:'https://vault.example',account:'holder',publicKeyJwk}
 const row={id:recordID(ciphertext),seq:7,createdAt:new Date().toISOString(),bytes:Buffer.from(ciphertext,'base64url').length,deleted:false}
 const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',origin:scope.origin,account:scope.account,at:row.createdAt,...row}
 const bytes=new TextEncoder().encode(JSON.stringify(body,Object.keys(body).sort()))
 const raw=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,bytes)
 return {scope,item:{...row,receipt:{publicKeyJwk,body,signature:Buffer.from(raw).toString('base64url')}}}
}
const entries:Entry[]=[
 {kind:'note',title:'private payroll',text:'\uFEFFoffline receipt\n☀'},
 {kind:'credential',title:'private payroll.json',bytes:Uint8Array.of(0,1,255,100)}
]
for(const entry of entries)test('private vault protects '+entry.kind+' and enforces receipt scope',async()=>{
 const cipher=await sealEntry(entry,secret)
 const {scope,item}=await sign(cipher)
 expect(Buffer.from(cipher,'base64url').includes(entry.title)).toBe(false)
 expect(await openEntry(item,cipher,scope,secret)).toEqual(entry)
 await expect(openEntry(item,cipher,scope,secret+'x')).rejects.toThrow()
 await expect(openEntry(item,cipher,{...scope,account:'other'},secret)).rejects.toThrow()
 await expect(openEntry({...item,deleted:true},cipher,scope,secret)).rejects.toThrow()
 await expect(openEntry({...item,bytes:item.bytes+1},cipher,scope,secret)).rejects.toThrow()
 await expect(openEntry({...item,id:'wrong'},cipher,scope,secret)).rejects.toThrow()
})
test('private vault rejects ordinary files, unsafe titles and blank notes',async()=>{
 const cipher=await encryptFile('ordinary.txt',new Uint8Array(2),secret)
 const {scope,item}=await sign(cipher)
 await expect(openEntry(item,cipher,scope,secret)).rejects.toThrow('regular file')
 await expect(sealEntry({kind:'note',title:'../wrong',text:'Hello'},secret)).rejects.toThrow()
 await expect(sealEntry({kind:'note',title:'note',text:' '},secret)).rejects.toThrow()
})
