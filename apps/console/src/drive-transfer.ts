import {prepareFile,validatePath,type PlannedRecord} from '../../../packages/dwn/drive.ts'
import {fingerprint,type Scope} from '../../../packages/dwn/index.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {maxGroupBytes,maxRecords,requireWorkspace,type Source} from './drive-files'
import {errorMessage} from './errors'
import * as session from './session'

export type Transfer={ids:string[],send:()=>Promise<void>,cancel:()=>Promise<void>}
type Progress=(message:string)=>void
export type LocalTransfer={
  confirm:(digest:string)=>Promise<void>
  send:(action:'start'|'part'|'cancel',body:Record<string,unknown>)=>Promise<unknown>
}
type Transport=Pick<typeof session,'api'|'ceremony'>|LocalTransfer
type Change=PlannedRecord|{id:string,bytes:0}
type Part={cursor:number,rows:Change[],next:string|null}
const hostedPath='/api/dwn/transfer/'
// Keep memory and retransmissions small even when the node permits 32 MiB requests.
const partBytes=Math.min(maxGroupBytes,8*1024*1024)

class Interrupted extends Error {}
export const retryableTransferError=(error:unknown)=>error instanceof Interrupted
async function post(transport:Transport,action:'start'|'part',body:Record<string,unknown>) {
  // A local storage error is definitive. Retrying a hosted call after losing
  // its response must reuse the same transfer and approval.
  if('send' in transport)return transport.send(action,body)
  try {return await transport.api(hostedPath+action,body)}
  catch(error) {
    if(error instanceof Error && error.name==='AbortError')throw error
    const status=error instanceof Error && 'status' in error ? error.status : undefined
    if(typeof status==='number' && status<500 && status!==408 && status!==429)throw error
    throw new Interrupted(errorMessage(error),{cause:error})
  }
}

// Commit to the order and boundaries of the entire selection. Only a small
// start command needs approval, regardless of how many parts follow.
function plan(scope:Scope,mode:'write'|'delete',records:Change[],label:string,
  progress:Progress,signal:AbortSignal,transport:Transport):Transfer {
  signal.throwIfAborted()
  if(!('send' in transport))requireWorkspace(scope.account)
  const transfer=btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
  const ids=records.map(row=>row.id)
  if(!ids.length||new Set(ids).size!==ids.length)throw Error('Choose one or more distinct records.')
  const parts:Part[]=[]
  let bytes=0
  for(let cursor=0;cursor<records.length;) {
    let end=cursor,size=0
    while(end<records.length && end-cursor<maxRecords && size+records[end].bytes<=partBytes)
      size+=records[end++].bytes
    if(end===cursor||!Number.isSafeInteger(bytes+size))throw Error('Invalid transfer size.')
    bytes+=size
    parts.push({cursor,rows:records.slice(cursor,end),next:null})
    cursor=end
  }
  let root:string|null=null
  for(let i=parts.length-1;i>=0;i--) {
    const p=parts[i]
    p.next=root
    const pairs=p.rows.map(row=>[row.id,row.bytes])
    root=hash(['zweb.drive.part/1',transfer,mode,p.cursor,pairs,p.next])
  }
  const input={transfer,mode,root,count:records.length,bytes,provider:fingerprint(scope.publicKeyJwk)}
  let approval:{approvalId?:string}|undefined,base:number|undefined,index=0
  let running:Promise<void>|undefined,stopped=false,pending=false
  function active() {
    signal.throwIfAborted()
    if(stopped)throw new DOMException('Transfer stopped.','AbortError')
  }
  function ack(reply:unknown,cursor:number):number {
    const done=cursor===input.count
    if(!reply||typeof reply!=='object'||!('transfer' in reply)||reply.transfer!==transfer||
      !('cursor' in reply)||reply.cursor!==cursor||!('done' in reply)||reply.done!==done||
      !('head' in reply)||typeof reply.head!=='number'||!Number.isSafeInteger(reply.head)||reply.head<0||
      (base!==undefined && reply.head!==base+(done?cursor:0)))
      throw Error('The node did not confirm this transfer. Sync records and try again.')
    return reply.head
  }
  async function resume() {
    active()
    if(base===undefined && !approval) {
      progress('Approve '+label+' in your wallet…')
      active()
      if('confirm' in transport) {
        await transport.confirm(hash(['zweb.local.transfer/1',scope.account,input]))
        approval={}
      } else {
        const digest=hash(['web5.command.v1',hostedPath+'start',input])
        const proof=await transport.ceremony('approve',{digest})
        if(typeof proof?.approvalId!=='string'||!proof.approvalId)throw Error('Missing wallet approval.')
        approval={approvalId:proof.approvalId}
      }
      active()
    }
    // A lost start reply must reuse the exact approval, even when the node
    // already consumed it. Only advance locally after a matching acknowledgment.
    if(base===undefined) {
      pending=true
      try {
        const reply=await post(transport,'start',{...input,...approval})
        base=ack(reply,0)
        approval=undefined
      } catch(error) {
        if(error instanceof Error && 'status' in error)pending=false
        throw error
      }
    }
    while(index<parts.length) {
      active()
      const {cursor,rows,next}=parts[index]
      progress((mode==='delete'?'Deleting':'send' in transport?'Saving':'Uploading')+' · Part '+(index+1)+' of '+parts.length)
      const values:string[]=[]
      for(const record of rows) {
        active()
        values.push('read' in record?await record.read():record.id)
      }
      active()
      ack(await post(transport,'part',{transfer,cursor,next,[mode]:values}),cursor+rows.length)
      // Acknowledged records no longer need file handles or encryption state.
      rows.length=0
      index++
      pending=index<parts.length
    }
    active()
  }
  return {
    ids,
    send() {
      return running??=resume().finally(()=>{running=undefined})
    },
    async cancel() {
      stopped=true
      // Never race a start or a part with cleanup. No need to wait on an
      // outstanding passkey dialog since its result cannot start a stopped plan.
      if(!pending)return
      await running?.catch(()=>{})
      if(pending) {
        if('send' in transport)await transport.send('cancel',{transfer})
        else await transport.api(hostedPath+'cancel',{transfer})
        pending=false
      }
    }
  }
}

export async function prepareUpload(key:CryptoKey,scope:Scope,files:Source[],progress:Progress,
  signal:AbortSignal,transport:Transport=session):Promise<Transfer> {
  signal.throwIfAborted()
  if(!files.length)throw Error('Choose a folder containing files or drop one or more files.')
  for(const {path} of files)validatePath(path)
  const records:PlannedRecord[]=[]
  let updateAt=0
  for(const [i,{file,path,kind}] of files.entries()) {
    signal.throwIfAborted()
    const label='Encrypting on this device · '+(i+1)+' of '+files.length
    if(performance.now()>=updateAt||i===files.length-1) {
      progress(label)
      updateAt=performance.now()+100
    }
    let bytes=0,percent=0
    const planned=await prepareFile(key,scope.account,file,path,kind,n=>{
      signal.throwIfAborted()
      bytes+=n
      const next=file.size?Math.floor(bytes/file.size*100):100
      if(next>percent && bytes<file.size && performance.now()>=updateAt) {
        percent=next
        progress(label+' · '+percent+'%')
        updateAt=performance.now()+100
      }
    })
    for(const row of planned)records.push(row)
  }
  const label=files.length===1 && files[0].kind==='note'?'1 note':files.length+(files.length===1?' file':' files')
  return plan(scope,'write',records,label,progress,signal,transport)
}

export async function prepareDelete(scope:Scope,ids:string[],progress:Progress,
  signal:AbortSignal,transport:Transport=session):Promise<Transfer> {
  signal.throwIfAborted()
  if(ids.some(id=>!/^sha256:[a-f0-9]{64}$/.test(id)))throw Error('Invalid deletion selection.')
  return plan(scope,'delete',ids.map(id=>({id,bytes:0})),'deletion',progress,signal,transport)
}
