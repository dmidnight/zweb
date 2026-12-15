// Client-only storage envelope. Any provider can store the exact same bytes.
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
const utf8=new TextEncoder()
const magic=utf8.encode('ZDW1')
export const fileLimit=510*1024
export type RecordItem={
 id:string,seq:number,bytes:number,createdAt:string,deleted:boolean,receipt:Receipt
}
type Body=Omit<RecordItem,'receipt'>&{profile:'zweb.storage/1',origin:string,account:string,at:string}
export type Receipt={body:Body,publicKeyJwk:JsonWebKey,signature:string}
export type Scope={origin:string,account:string,publicKeyJwk:JsonWebKey}
function check(ok:unknown,why:string):asserts ok{if(!ok)throw Error(why)}
function encode(raw:Uint8Array){
 let ascii=''
 for(let i=0;i<raw.length;i+=8192)ascii+=String.fromCharCode(...raw.subarray(i,i+8192))
 return btoa(ascii).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(input:string){
 check(typeof input==='string'&&input.length<=699051&&/^[A-Za-z0-9_-]+$/.test(input),'Invalid encoding.')
 const raw=Uint8Array.from(atob(input.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))
 check(encode(raw)===input,'Invalid encoding.')
 return raw
}
export const recordID=(ciphertext:string)=>'sha256:'+bytesToHex(sha256(decode(ciphertext)))
function validName(name:string){
 check(name && name.isWellFormed() && !/[\x00-\x1f\x7f/\\\u202a-\u202e\u2066-\u2069]/.test(name) && !['.','..'].includes(name),'Use a safe file name without path separators.')
}
async function derive(passphrase:string,salt:Uint8Array<ArrayBuffer>,use:'encrypt'|'decrypt'){
 check(passphrase.isWellFormed()&&Array.from(passphrase.trim()).length>=14&&passphrase.length<=4096,'Use a passphrase of at least 14 characters.')
 const secret=utf8.encode(passphrase)
 try{
  const base=await crypto.subtle.importKey('raw',secret,'PBKDF2',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations:600000,salt},base,{name:'AES-GCM',length:256},false,[use])
 }finally{secret.fill(0)}
}
export async function encryptFile(name:string,bytes:Uint8Array,passphrase:string){
 validName(name)
 const title=utf8.encode(name)
 check(title.length<=1024&&bytes.length<=fileLimit,'Choose a file up to 510 KiB with a shorter name.')
 const header=crypto.getRandomValues(new Uint8Array(32))
 header.set(magic)
 const plain=new Uint8Array(2+title.length+bytes.length)
 new DataView(plain.buffer).setUint16(0,title.length)
 plain.set(title,2)
 plain.set(bytes,title.length+2)
 try{
  const key=await derive(passphrase,header.slice(4,20),'encrypt')
  const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:header.slice(20),additionalData:header},key,plain)
  const output=new Uint8Array(header.length+cipher.byteLength)
  output.set(header);output.set(new Uint8Array(cipher),32)
  return encode(output)
 }finally{plain.fill(0)}
}
export async function decryptFile(id:string,ciphertext:string,passphrase:string){
 const raw=decode(ciphertext)
 check(recordID(ciphertext)===id&&raw.length>=51&&magic.every((b,i)=>raw[i]===b),'The downloaded record is invalid.')
 const key=await derive(passphrase,raw.slice(4,20),'decrypt')
 const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:raw.slice(20,32),additionalData:raw.slice(0,32)},key,raw.slice(32))
   .catch(()=>{throw Error('Unable to decrypt. Check the passphrase and try again.')}))
 try{
  const end=2+new DataView(plain.buffer).getUint16(0)
  check(end<=1026&&end<=plain.length&&plain.length-end<=fileLimit,'Invalid file metadata.')
  const name=new TextDecoder('utf-8',{fatal:true}).decode(plain.slice(2,end))
  validName(name)
  return {name,bytes:plain.slice(end)}
 }finally{plain.fill(0)}
}

export function fingerprint(key:JsonWebKey){
 const {kty,crv,x,y}=key
 check(kty==='EC'&&crv==='P-256'&&x&&y&&decode(x).length===32&&decode(y).length===32&&!key.d,'Invalid storage key.')
 return 'sha256:'+bytesToHex(sha256(utf8.encode(JSON.stringify({crv,kty,x,y}))))
}
export async function verifyReceipt(item:RecordItem,scope:Scope){
 const {body,publicKeyJwk,signature}=item.receipt
 check(fingerprint(publicKeyJwk)===fingerprint(scope.publicKeyJwk),'Storage provider key changed.')
 check(body.profile==='zweb.storage/1'&&body.account===scope.account&&body.origin===scope.origin&&
   body.id===item.id&&/^sha256:[0-9a-f]{64}$/.test(item.id)&&body.seq===item.seq&&Number.isSafeInteger(item.seq)&&item.seq>0&&
   body.bytes===item.bytes&&Number.isSafeInteger(item.bytes)&&item.bytes>=0&&body.deleted===item.deleted&&typeof item.deleted==='boolean'&&
   body.createdAt===item.createdAt&&Number.isFinite(Date.parse(body.createdAt))&&Number.isFinite(Date.parse(body.at)),
   'Storage receipt does not match this record.')
 const key=await crypto.subtle.importKey('jwk',scope.publicKeyJwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify'])
 const message=JSON.stringify(body,Object.keys(body).sort())
 check(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,decode(signature),utf8.encode(message)),'Invalid storage receipt signature.')
 return item
}

export type Provider=Scope&{write:(ciphertext:string,signal:AbortSignal)=>Promise<RecordItem>}
// Each adapter owns its own authentication. Keys must be pinned independently
// by the caller. Retain partial successes for retry with the same ciphertext.
export async function fanout(ciphertext:string,providers:Provider[],required:number,timeoutMs=30000){
 const id=recordID(ciphertext),size=decode(ciphertext).length
 check(size>=48&&Number.isInteger(required)&&required>=1&&required<=providers.length&&providers.length<=16,'Invalid fan-out policy.')
 check(new Set(providers.map(p=>fingerprint(p.publicKeyJwk))).size===providers.length&&
   new Set(providers.map(p=>new URL(p.origin).origin)).size===providers.length,'Choose distinct storage providers.')
 const outcomes=await Promise.allSettled(providers.map(async p=>{
   const signal=AbortSignal.timeout(timeoutMs)
   const timeout=new Promise<never>((_,reject)=>signal.addEventListener('abort',()=>reject(Error('Storage request timed out.')),{once:true}))
   const item=await Promise.race([p.write(ciphertext,signal),timeout])
   check(item.id===id&&!item.deleted&&item.bytes===size,'Unexpected record.')
   return verifyReceipt(item,p)
 }))
 const receipts=outcomes.flatMap(o=>o.status==='fulfilled'?[o.value.receipt]:[])
 return {id,met:receipts.length>=required,receipts,failed:providers.filter((_,i)=>outcomes[i].status==='rejected').map(p=>p.origin)}
}

export type Grant=Scope&{id:string,bytes:number,token:string,expiresAt:string}
// Use from a trusted client such as Bun. The caller chooses the destination
// independently of the grant. A browser deployment may prohibit this by CSP.
export function deliveryProvider(target:Scope,grant:Grant):Provider{
 const url=new URL(target.origin)
 check(url.origin===target.origin&&(url.protocol==='https:'||url.protocol==='http:'&&url.hostname==='localhost'),'Invalid storage origin.')
 check(target.origin===grant.origin&&target.account===grant.account&&fingerprint(target.publicKeyJwk)===fingerprint(grant.publicKeyJwk),'Incorrect provider.')
 check(decode(grant.token).length===32,'Invalid delivery grant.')
 return {...target,async write(ciphertext,signal){
   check(Date.parse(grant.expiresAt)>Date.now()&&grant.id===recordID(ciphertext)&&grant.bytes===decode(ciphertext).length,'Expired or mismatched upload grant.')
   const response=await fetch(url.origin+'/api/dwn/deliver',{method:'POST',signal,redirect:'error',credentials:'omit',referrerPolicy:'no-referrer',
     headers:{'Content-Type':'application/json',Authorization:'Bearer '+grant.token},body:JSON.stringify({ciphertext})})
   check(response.ok&&response.body,'Delivery rejected.')
   const reader=response.body.getReader()
   const decoder=new TextDecoder('utf-8',{fatal:true})
   let text='',length=0
   try{
    for(;;){
     const {value,done}=await reader.read()
     if(done)break
     length+=value.length
     check(length<=8192,'Receipt too large.')
     text+=decoder.decode(value,{stream:true})
    }
    text+=decoder.decode()
   }finally{await reader.cancel().catch(()=>{})}
   const item:RecordItem=JSON.parse(text)
   check(item.id===grant.id&&item.bytes===grant.bytes&&!item.deleted,'Incorrect delivery receipt.')
   return verifyReceipt(item,target)
 }}
}
