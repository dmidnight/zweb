// Content-addressed ciphertext with independently verifiable node receipts.
import {sha256} from '@noble/hashes/sha256'
import {bytesToHex} from '@noble/hashes/utils'
const utf8=new TextEncoder()
export type RecordItem={
 id:string,seq:number,bytes:number,createdAt:string,deleted:boolean,receipt:Receipt
}
type Body=Omit<RecordItem,'receipt'>&{profile:'zweb.storage/1',origin:string,account:string,at:string}
export type StoragePublicKey={kty:'AKP',alg:'ML-DSA-65',pub:string}
export type Receipt={body:Body,publicKeyJwk:StoragePublicKey,signature:string}
export type Scope={origin:string,account:string,publicKeyJwk:StoragePublicKey}
function check(ok:unknown,why:string):asserts ok{if(!ok)throw Error(why)}
function encode(raw:Uint8Array){
 if(typeof raw.toBase64==='function')return raw.toBase64({alphabet:'base64url',omitPadding:true})
 let ascii=''
 for(let i=0;i<raw.length;i+=8192)ascii+=String.fromCharCode(...raw.subarray(i,i+8192))
 return btoa(ascii).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
function decode(input:string){
 check(typeof input==='string'&&input.length<=699051&&/^[A-Za-z0-9_-]+$/.test(input),'Invalid encoding.')
 const raw=typeof Uint8Array.fromBase64==='function'
   ?Uint8Array.fromBase64(input,{alphabet:'base64url'}):decodeBinary(input)
 check(encode(raw)===input,'Invalid encoding.')
 return raw
}
function decodeBinary(input:string){
 const binary=atob(input.replaceAll('-','+').replaceAll('_','/'))
 const raw=new Uint8Array(binary.length)
 for(let i=0;i<raw.length;i++)raw[i]=binary.charCodeAt(i)
 return raw
}
export const recordID=(ciphertext:string)=>'sha256:'+bytesToHex(sha256(decode(ciphertext)))
// The RFC 9964 AKP thumbprint includes the algorithm. Reject any additional
// fields, including private parameters, before caching a provider key.
export function fingerprint(key:StoragePublicKey){
 const {kty,alg,pub}=key
 check(Object.keys(key).length===3&&kty==='AKP'&&alg==='ML-DSA-65'&&typeof pub==='string'&&pub.length===2603,'Invalid storage key.')
 const raw=decode(pub)
 check(raw.length===1952&&raw.some(Boolean),'Invalid storage key.')
 return 'sha256:'+bytesToHex(sha256(utf8.encode(JSON.stringify({alg,kty,pub}))))
}

type Verify=(publicKey:Uint8Array,message:Uint8Array,signature:Uint8Array)=>boolean
let verifier:Promise<Verify>|undefined
async function loadVerifier():Promise<Verify>{
 // Both the wallet and the Bun SDK consume the same Rust/WASM artifact.
 // URLs are fixed by this package and never provided by a remote node.
 const local=typeof Bun!=='undefined'
 const root=local?new URL('../../apps/console/public/assets/',import.meta.url).href:'/assets/'
 const module=await import(root+'device_signature.js')
 const wasm=local?await Bun.file(new URL('device_signature_bg.wasm',root)).arrayBuffer():root+'device_signature_bg.wasm'
 await module.default({module_or_path:wasm})
 return module.verify_device as Verify
}
export async function verifyReceipt(item:RecordItem,scope:Scope){
 const {body,publicKeyJwk,signature}=item.receipt
 check(fingerprint(publicKeyJwk)===fingerprint(scope.publicKeyJwk),'Storage provider key changed.')
 check(Object.keys(body).length===9&&body.profile==='zweb.storage/1'&&body.account===scope.account&&body.origin===scope.origin&&
   body.id===item.id&&/^sha256:[0-9a-f]{64}$/.test(item.id)&&body.seq===item.seq&&Number.isSafeInteger(item.seq)&&item.seq>0&&
   body.bytes===item.bytes&&Number.isSafeInteger(item.bytes)&&item.bytes>0&&item.bytes<=524288&&body.deleted===item.deleted&&typeof item.deleted==='boolean'&&
   body.createdAt===item.createdAt&&typeof body.createdAt==='string'&&typeof body.at==='string'&&
   Number.isFinite(Date.parse(body.createdAt))&&Number.isFinite(Date.parse(body.at)),
   'Storage receipt does not match this record.')
 check(typeof signature==='string'&&signature.length===4412,'Invalid storage receipt signature.')
 const verify=await (verifier??=loadVerifier().catch(error=>{verifier=undefined;throw error}))
 const message=JSON.stringify(body,Object.keys(body).sort())
 check(verify(decode(scope.publicKeyJwk.pub),utf8.encode(message),decode(signature)),'Invalid storage receipt signature.')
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
     check(length<=12*1024,'Receipt too large.')
     text+=decoder.decode(value,{stream:true})
    }
    text+=decoder.decode()
   }finally{await reader.cancel().catch(()=>{})}
   const item:RecordItem=JSON.parse(text)
   check(item.id===grant.id&&item.bytes===grant.bytes&&!item.deleted,'Incorrect delivery receipt.')
   return verifyReceipt(item,target)
 }}
}
