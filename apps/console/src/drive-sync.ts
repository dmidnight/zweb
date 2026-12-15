import {fingerprint,recordID,verifyReceipt,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {chunkPrefix,manifestPrefix,maxManifestBytes,openFile,openManifest,storedBytes,type Manifest} from '../../../packages/dwn/drive.ts'
import {api,command} from './session'
import {maxGroupBytes,maxRecords} from './drive-files'
import {errorMessage} from './errors'

type Row=RecordItem&{prefix?:string}
type Usage={storageMode:'self-hosted'|'hosted',quotaBytes:number|null,usedBytes:number,cursor:number}
type Page=Usage&Pick<Scope,'publicKeyJwk'>&{items:Row[],more:boolean}
export type Entry=Pick<Manifest,'kind'|'size'|'path'|'name'|'chunks'>&{item:Row}
export type Drive=Usage&{records:Map<string,Row>,scope:Scope,files:Map<string,Entry>,packages:Row[],warning:string}

type Read=Row&{ciphertext:string}
async function checked(scope:Scope,item:Row,response:Read) {
  if(response.id!==item.id || response.deleted || response.seq!==item.seq || storedBytes(response.ciphertext)!==item.bytes ||
    recordID(response.ciphertext)!==item.id)throw Error('The downloaded record does not match its receipt.')
  await verifyReceipt(response,scope)
  return response.ciphertext
}
export async function readRecord(scope:Scope,item:Row) {
  return checked(scope,item,await api('/api/dwn/read',{id:item.id}))
}
async function readMany(scope:Scope,rows:Row[]) {
  const ids=rows.map(row=>row.id)
  const {items}:{items:Read[]}=await api('/api/dwn/read',{ids})
  if(!Array.isArray(items)||items.length!==rows.length)throw Error('Incomplete storage response.')
  const records=new Map<string,string>()
  for(const [i,row] of rows.entries())records.set(row.id,await checked(scope,row,items[i]))
  return records
}
function chunk(data:Drive,id:string) {
  const record=data.records.get(id)
  if(!record)throw Error('A file chunk is missing. Sync records and try again.')
  return record
}
function rowsFor(data:Drive,entry:Entry) {
  return [entry.item,...entry.chunks.map(id=>chunk(data,id))]
}
async function open(key:CryptoKey,account:string,entry:Entry,records:Map<string,string>) {
  const id=entry.item.id
  const m=await openManifest(key,account,id,records.get(id)!)
  return openFile(key,account,m,async id=>records.get(id)!)
}
export async function downloadFile(key:CryptoKey,data:Drive,entry:Entry) {
  return open(key,data.scope.account,entry,await readMany(data.scope,rowsFor(data,entry)))
}

// Read at most one bounded group at a time. A folder of tiny files takes a
// single node snapshot per group, just like a file with many encrypted chunks.
function* downloadGroups(data:Drive,entries:Entry[]) {
  let rows:Row[]=[],files:Entry[]=[],bytes=0
  for(const entry of entries) {
    const next=rowsFor(data,entry)
    const size=next.reduce((sum,row)=>sum+row.bytes,0)
    if(size>maxGroupBytes||next.length>maxRecords)throw Error('Invalid file size.')
    if(bytes+size>maxGroupBytes||rows.length+next.length>maxRecords) {
      yield {files,rows}
      rows=[];files=[];bytes=0
    }
    files.push(entry);rows.push(...next);bytes+=size
  }
  if(rows.length)yield {files,rows}
}
export async function* downloadFiles(key:CryptoKey,data:Drive,entries:Entry[]) {
  for(const {files,rows} of downloadGroups(data,entries)) {
    const records=await readMany(data.scope,rows)
    for(const entry of files) {
      const blob=await open(key,data.scope.account,entry,records)
      yield {path:entry.path+(entry.kind==='note'?'.txt':''),blob}
    }
  }
}
export async function encryptedBackup(data:Drive,entry:Entry) {
  const records=await readMany(data.scope,rowsFor(data,entry))
  const id=entry.item.id,ciphertext=records.get(id)!
  records.delete(id)
  return {id,ciphertext,chunks:Object.fromEntries(records)}
}

export async function syncDrive(account:string,key:CryptoKey,previous?:Drive):Promise<Drive> {
  const pin='zweb.storage.pin/'+account
  const records=new Map(previous?.records)
  let cursor=previous?.cursor??0
  let page:Page,scope:Scope
  do {
    page=await api('/api/dwn/list',{after:cursor,limit:100})
    const {storageMode,usedBytes,quotaBytes}=page
    const usageValid=storageMode==='self-hosted'?quotaBytes===null:
      storageMode==='hosted'&&quotaBytes!==null&&Number.isSafeInteger(quotaBytes)&&quotaBytes>=0
    if(!usageValid||!Number.isSafeInteger(usedBytes)||usedBytes<0)throw Error('Invalid storage usage response.')
    const fp=fingerprint(page.publicKeyJwk)
    const saved=localStorage.getItem(pin)
    if(saved&&saved!==fp)throw Error('Storage signing key changed. Check with the operator before using this node.')
    scope={publicKeyJwk:page.publicKeyJwk,origin:location.origin,account}
    const start=cursor
    for(const item of page.items) {
      await verifyReceipt(item,scope)
      if(item.seq<=cursor)throw Error('Out-of-order storage receipt.')
      if(item.deleted)records.delete(item.id)
      else {
        if(!item.prefix||!/^[a-zA-Z0-9_-]{11}$/.test(item.prefix))throw Error('Missing encrypted record header.')
        records.set(item.id,item)
      }
      cursor=item.seq
    }
    if(cursor!==page.cursor || page.more&&start===cursor)throw Error('Stale storage snapshot.')
    if(!saved)localStorage.setItem(pin,fp)
  } while(page.more)

  // Prefixes are untrusted routing hints. Only authenticated manifests supply
  // names and chunk IDs. Never cache decrypted file contents or note bodies.
  const files=new Map<string,Entry>()
  const packages:Row[]=[],pending:Row[]=[]
  for(const item of records.values()) {
    if(item.prefix===chunkPrefix)continue
    if(item.prefix!==manifestPrefix){packages.push(item);continue}
    const known=previous?.files.get(item.id)
    if(known)files.set(item.id,known)
    else pending.push(item)
  }
  let warning=''
  for(let i=0;i<pending.length;i+=maxRecords) {
    // Even a forged prefix on a full-size chunk must not inflate the manifest read budget.
    const rows=pending.slice(i,i+maxRecords).filter(item=>item.bytes<=maxManifestBytes)
    if(rows.length!==Math.min(maxRecords,pending.length-i))warning='Some file metadata exceeded the size limit.'
    if(!rows.length)continue
    const contents=await readMany(scope,rows)
    for(const item of rows) {
      try {
        const {path,name,kind,size,chunks}=await openManifest(key,account,item.id,contents.get(item.id)!)
        files.set(item.id,{item,path,name,kind,size,chunks})
      } catch (error) {
        warning='Some records could not be opened. '+errorMessage(error)
      }
    }
  }
  for(const entry of files.values()) {
    if(entry.chunks.some(id=>!records.has(id)))warning='Some file chunks are missing. Sync records again or restore from a backup.'
  }
  const {storageMode,usedBytes,quotaBytes}=page
  return {cursor,records,scope,files,packages,warning,usedBytes,storageMode,quotaBytes}
}

export async function batch(scope:Scope,action:{write:string[]}|{delete:string[]}) {
  const {items}:{items:RecordItem[]}=await command('/api/dwn/batch',action)
  const ids='write' in action?action.write.map(recordID):action.delete
  const bad='The node did not confirm every record. Sync records and try again.'
  if(items.length!==ids.length)throw Error(bad)
  for(const [index,item] of items.entries()) {
    if(item.id!==ids[index]||item.deleted!==('delete' in action)||
       ('write' in action&&item.bytes!==storedBytes(action.write[index])))throw Error(bad)
    await verifyReceipt(item,scope)
  }
}
export function* deletionGroups(entries:Entry[]) {
  let ids:string[]=[]
  for(const entry of entries) {
    if(ids.length+1+entry.chunks.length>maxRecords) {
      yield ids
      ids=[]
    }
    ids.push(...entry.chunks,entry.item.id)
  }
  if(ids.length)yield ids
}
