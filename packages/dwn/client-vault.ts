// Keep the client vault portable as ordinary ZDW1 records. The type marker and
// title live inside the authenticated encrypted filename, never in the index.
import {decryptFile,encryptFile,fileLimit,recordID,verifyReceipt,type RecordItem,type Scope} from './index.ts'

const notePrefix='zweb-note.'
const filePrefix='zweb-credential.'
export type Entry={kind:'note',title:string,text:string}|{kind:'credential',title:string,bytes:Uint8Array<ArrayBuffer>}

export async function sealEntry(entry:Entry,secret:string){
 const title=entry.title.trim()
 if(!title||title.length>220)throw Error('Use a title of 1–220 characters.')
 if(entry.kind==='credential'){
  if(!entry.bytes.length||entry.bytes.length>fileLimit)throw Error('Choose a non-empty credential file up to 510 KiB.')
  return encryptFile(filePrefix+title,entry.bytes,secret)
 }
 if(!entry.text.trim()||!entry.text.isWellFormed())throw Error('Enter a non-empty note.')
 const raw=new TextEncoder().encode(entry.text)
 try{return await encryptFile(notePrefix+title+'.txt',raw,secret)}
 finally{raw.fill(0)}
}

export async function verifyEntry(item:RecordItem,ciphertext:string,scope:Scope){
 if(item.deleted||item.id!==recordID(ciphertext)||item.bytes!==Math.floor(ciphertext.length*3/4))throw Error('The vault record does not match the encrypted bytes.')
 await verifyReceipt(item,scope)
}

export async function openEntry(item:RecordItem,ciphertext:string,scope:Scope,secret:string):Promise<Entry>{
 await verifyEntry(item,ciphertext,scope)
 const {name,bytes}=await decryptFile(item.id,ciphertext,secret)
 if(name.startsWith(filePrefix))return {kind:'credential',title:name.slice(filePrefix.length),bytes}
 try{
  if(!name.startsWith(notePrefix)||!name.endsWith('.txt'))throw Error('This is a regular file. Open it from Records instead.')
  return {kind:'note',title:name.slice(notePrefix.length,-4),text:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)}
 }finally{bytes.fill(0)}
}
