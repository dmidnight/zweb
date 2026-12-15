import {fingerprint,recordID,verifyReceipt,type RecordItem,type Scope} from '../../../packages/dwn/index.ts'
import {chunkPrefix,indexPrefix,manifestPrefix,maxManifestBytes,openFileChunks,openManifest,storedBytes,type Manifest} from '../../../packages/dwn/drive.ts'
import {api,command} from './session'
import {maxRecords,requireWorkspace} from './drive-files'
import {errorMessage} from './errors'

type Row=RecordItem&{prefix?:string}
type Usage={storageMode:'self-hosted'|'hosted',quotaBytes:number|null,usedBytes:number,cursor:number}
type Page=Usage&Pick<Scope,'publicKeyJwk'>&{items:Row[],more:boolean}
export type Entry=Pick<Manifest,'kind'|'size'|'path'|'name'|'chunks'>&{item:Row,indexes:string[]}
export type LocalSource={
  scope:()=>Scope
  list:(body:{after:number,limit:number})=>Promise<Page>
  read:(body:{id:string})=>Promise<Read>
  readMany:(body:{ids:string[]})=>Promise<{items:Read[]}>
}
export type Drive=Usage&{records:Map<string,Row>,scope:Scope,source?:LocalSource,files:Map<string,Entry>,packages:Row[],warning:string}

type Read=Row&{ciphertext:string}
async function checked(scope:Scope,item:Row,response:Read) {
  if(response.id!==item.id || response.deleted || response.seq!==item.seq || response.createdAt!==item.createdAt ||
    response.bytes!==item.bytes || storedBytes(response.ciphertext)!==item.bytes ||
    recordID(response.ciphertext)!==item.id)throw Error('The downloaded record does not match its receipt.')
  await verifyReceipt(response,scope)
  return response.ciphertext
}
export async function readRecord(scope:Scope,item:Row,source?:LocalSource) {
  if(!source)requireWorkspace(scope.account)
  const body={id:item.id}
  return checked(scope,item,source?await source.read(body):await api('/api/dwn/read',body))
}
async function readMany(scope:Scope,rows:Row[],source?:LocalSource) {
  if(!source)requireWorkspace(scope.account)
  const ids=rows.map(row=>row.id)
  const {items}:{items:Read[]}=source?await source.readMany({ids}):await api('/api/dwn/read',{ids})
  if(!Array.isArray(items)||items.length!==rows.length)throw Error('Incomplete storage response.')
  const records=new Map<string,string>()
  for(const [i,row] of rows.entries())records.set(row.id,await checked(scope,row,items[i]))
  return records
}
function record(records:Map<string,Row>,id:string) {
  const item=records.get(id)
  if(!item)throw Error('A file chunk is missing. Sync records and try again.')
  return item
}
function* dependencies(entry:Entry) {
  yield* entry.indexes
  yield* entry.chunks
}

// Download in authenticated traversal order. A read page can span many small
// files, or stop anywhere within a large file. Never accumulate the ciphertext
// for the entire selection in a map or in one JSON string.
function* downloadGroups(data:Drive,entries:Entry[]) {
  let rows:Row[]=[],bytes=0
  for(const entry of entries) {
    for(const id of fileIds(entry)) {
      const row=record(data.records,id)
      if(bytes+row.bytes>4*1024*1024||rows.length===maxRecords) {
        yield rows
        rows=[];bytes=0
      }
      rows.push(row);bytes+=row.bytes
    }
  }
  if(rows.length)yield rows
}
function* fileIds(entry:Entry) {
  yield entry.item.id
  yield* dependencies(entry)
}
function reader(data:Drive,entries:Entry[]) {
  const pages=downloadGroups(data,entries)
  let records=new Map<string,string>()
  return async (id:string)=>{
    if(!records.size){
      const page=pages.next()
      if(page.done)throw Error('Incomplete file.')
      records=await readMany(data.scope,page.value,data.source)
    }
    const ciphertext=records.get(id)
    if(!ciphertext)throw Error('The file does not match its manifest.')
    records.delete(id)
    return ciphertext
  }
}

async function* plaintext(key:CryptoKey,account:string,entry:Entry,read:ReturnType<typeof reader>) {
  const id=entry.item.id
  const manifest=await openManifest(key,account,id,await read(id),read)
  for await(const bytes of openFileChunks(key,account,manifest,read)){
    try {yield bytes} finally {bytes.fill(0)}
  }
}
export function downloadChunks(key:CryptoKey,data:Drive,entry:Entry) {
  return plaintext(key,data.scope.account,entry,reader(data,[entry]))
}
// Consume each file before advancing the archive iterator. Await the write of
// each plaintext buffer before requesting the next, which wipes the previous.
export async function* streamFiles(key:CryptoKey,data:Drive,entries:Entry[]) {
  const read=reader(data,entries)
  for(const entry of entries)yield {
    path:entry.path+(entry.kind==='note'?'.txt':''),size:entry.size,
    chunks:plaintext(key,data.scope.account,entry,read)
  }
}
async function blob(chunks:AsyncIterable<Uint8Array<ArrayBuffer>>,type='application/octet-stream') {
  const parts:Blob[]=[]
  for await(const bytes of chunks)parts.push(new Blob([bytes]))
  return new Blob(parts,{type})
}
export function downloadFile(key:CryptoKey,data:Drive,entry:Entry) {
  return blob(downloadChunks(key,data,entry))
}
export async function* downloadFiles(key:CryptoKey,data:Drive,entries:Entry[]) {
  for await(const {path,chunks} of streamFiles(key,data,entries))yield {path,blob:await blob(chunks)}
}

// Keep index pages ahead of chunks so the offline wallet can authenticate
// dependencies in a single pass, even for exports above the JS string limit.
export async function* encryptedChunks(data:Drive,entry:Entry) {
  const text=new TextEncoder()
  const read=reader(data,[entry]),id=entry.item.id
  const ciphertext=await read(id)
  yield text.encode('{"id":'+JSON.stringify(id)+',"ciphertext":'+JSON.stringify(ciphertext)+',"chunks":{')
  let comma=''
  for(const dependency of dependencies(entry)){
    yield text.encode(comma+JSON.stringify(dependency)+':'+JSON.stringify(await read(dependency)))
    comma=','
  }
  yield text.encode('}}')
}
// Small programmatic exports only. Wallet downloads use encryptedChunks.
export async function encryptedBackup(data:Drive,entry:Entry) {
  const read=reader(data,[entry]),id=entry.item.id
  const ciphertext=await read(id),chunks:Record<string,string>={}
  for(const dependency of dependencies(entry))chunks[dependency]=await read(dependency)
  return {id,ciphertext,chunks}
}

export async function syncDrive(account:string,key:CryptoKey,previous?:Drive,expectedDeletedIds?:string[],source=previous?.source):Promise<Drive> {
  if(!source)requireWorkspace(account)
  const pin='zweb.storage.pin/'+account
  const local=source?.scope()
  if((local&&(local.account!==account||local.origin!==location.origin))||
     (previous&&(previous.scope.account!==account||previous.scope.origin!==location.origin||previous.source!==source)))
    throw Error('Storage belongs to another wallet. Reopen your wallet and try again.')
  const records=new Map(previous?.records)
  const deletions=new Set(expectedDeletedIds)
  let cursor=previous?.cursor??0
  let page:Page,scope:Scope
  do {
    const query={after:cursor,limit:100}
    page=source?await source.list(query):await api('/api/dwn/list',query)
    if(!Array.isArray(page.items)||page.items.length>100||typeof page.more!=='boolean')throw Error('Invalid storage page.')
    const {storageMode,usedBytes,quotaBytes}=page
    const usageValid=storageMode==='self-hosted'?quotaBytes===null:
      storageMode==='hosted'&&quotaBytes!==null&&Number.isSafeInteger(quotaBytes)&&quotaBytes>=0
    if(!usageValid||!Number.isSafeInteger(usedBytes)||usedBytes<0)throw Error('Invalid storage usage response.')
    const fp=fingerprint(page.publicKeyJwk)
    const saved=local?fingerprint(local.publicKeyJwk):localStorage.getItem(pin)
    if(saved&&saved!==fp||previous&&fingerprint(previous.scope.publicKeyJwk)!==fp)
      throw Error(local?'Storage signing key does not match this wallet.':'Storage signing key changed. Check with the operator before using this node.')
    scope={publicKeyJwk:page.publicKeyJwk,origin:location.origin,account}
    const start=cursor
    for(const item of page.items) {
      await verifyReceipt(item,scope)
      if(item.seq<=cursor)throw Error('Out-of-order storage receipt.')
      if(item.deleted) {
        records.delete(item.id)
        deletions.delete(item.id)
      }
      else {
        if(!item.prefix||!/^[a-zA-Z0-9_-]{11}$/.test(item.prefix))throw Error('Missing encrypted record header.')
        // Reuse the provider key after verification. Otherwise each 500 KiB
        // chunk retains another copy of the same ML-DSA key in memory.
        item.receipt.publicKeyJwk=scope.publicKeyJwk
        records.set(item.id,item)
      }
      cursor=item.seq
    }
    if(cursor!==page.cursor || page.more&&start===cursor)throw Error('Stale storage snapshot.')
    if(!local&&!saved)localStorage.setItem(pin,fp)
  } while(page.more)
  if(deletions.size||expectedDeletedIds?.some(id=>records.has(id)))throw Error('Missing deletion receipts. Sync records and try again.')

  // Prefixes are untrusted routing hints. Only authenticated manifests supply
  // names and chunk IDs. Never cache decrypted file contents or note bodies.
  const files=new Map<string,Entry>()
  const packages:Row[]=[],pending:Row[]=[]
  for(const item of records.values()) {
    if(item.prefix===chunkPrefix||item.prefix===indexPrefix)continue
    if(item.prefix!==manifestPrefix){packages.push(item);continue}
    const known=previous?.files.get(item.id)
    if(known)files.set(item.id,known)
    else pending.push(item)
  }
  let warning=''
  async function readIndex(id:string) {
    const row=record(records,id)
    if(row.bytes>maxManifestBytes)throw Error('Invalid index page.')
    return readRecord(scope,row,source)
  }
  for(let i=0;i<pending.length;i+=maxRecords) {
    // Even a forged prefix on a full-size chunk must not inflate the manifest read budget.
    const rows=pending.slice(i,i+maxRecords).filter(item=>item.bytes<=maxManifestBytes)
    if(rows.length!==Math.min(maxRecords,pending.length-i))warning='Some file metadata exceeded the size limit.'
    if(!rows.length)continue
    const contents=await readMany(scope,rows,source)
    for(const item of rows) {
      try {
        const {path,name,kind,size,chunks,indexes=[]}=await openManifest(key,account,item.id,contents.get(item.id)!,readIndex)
        files.set(item.id,{item,path,name,kind,size,chunks,indexes})
      } catch (error) {
        warning='Some records could not be opened. '+errorMessage(error)
      }
    }
  }
  for(const entry of files.values()) {
    if(entry.indexes.some(id=>!records.has(id))||entry.chunks.some(id=>!records.has(id)))warning='Some file chunks are missing. Sync records again or restore from a backup.'
  }
  const {storageMode,usedBytes,quotaBytes}=page
  return {cursor,records,scope,source,files,packages,warning,usedBytes,storageMode,quotaBytes}
}

export async function batch(scope:Scope,action:{write:string[]}|{delete:string[]}) {
  requireWorkspace(scope.account)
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
export function deletionIds(entries:Entry[]) {
  const ids:string[]=[]
  for(const entry of entries) {
    for(const id of dependencies(entry))ids.push(id)
    ids.push(entry.item.id)
  }
  return ids
}
export function* deletionGroups(entries:Entry[]) {
  const ids=deletionIds(entries)
  for(let i=0;i<ids.length;i+=maxRecords)yield ids.slice(i,i+maxRecords)
}
