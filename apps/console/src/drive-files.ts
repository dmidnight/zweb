import {validatePath,type Manifest} from '../../../packages/dwn/drive.ts'

export type Source = {file:File,path:string,kind?:Manifest['kind']}
export function pickedFiles(files:FileList) {
  return Array.from(files,file=>({file,path:file.webkitRelativePath||file.name}))
}

async function walk(entry:FileSystemEntry,parent:string,out:Source[],signal?:AbortSignal) {
  signal?.throwIfAborted()
  const path=parent+entry.name
  validatePath(path)
  if(entry.isFile) {
    const file=await new Promise<File>((ok,fail)=>(entry as FileSystemFileEntry).file(ok,fail))
    signal?.throwIfAborted()
    out.push({file,path})
  } else if(entry.isDirectory) {
    const reader=(entry as FileSystemDirectoryEntry).createReader()
    // A directory can require several readEntries calls, even on a local disk.
    for(;;) {
      signal?.throwIfAborted()
      const children=await new Promise<FileSystemEntry[]>((ok,fail)=>reader.readEntries(ok,fail))
      signal?.throwIfAborted()
      if(!children.length)break
      for(const child of children)await walk(child,path+'/',out,signal)
    }
  } else throw Error('Choose regular files or folders.')
}

export async function droppedFiles(transfer:DataTransfer,signal?:AbortSignal) {
  signal?.throwIfAborted()
  // The browser only permits access to dataTransfer during the drop event.
  const entries=Array.from(transfer.items).filter(i=>i.kind==='file').map(i=>i.webkitGetAsEntry?.())
  if(!entries.some(Boolean))return pickedFiles(transfer.files)
  const files:Source[]=[]
  for(const entry of entries) {
    if(!entry)throw Error('Could not read the entire selection. Choose the files with Add files or Add folder.')
    await walk(entry,'',files,signal)
  }
  return files
}

// Transport limits apply to each request, independent of file or folder size.
export const maxRecords=256
export const maxGroupBytes=32*1024*1024

// An omitted local adapter must never turn a DID operation into a request
// carrying a workspace cookie, even when both clients share an origin.
export function requireWorkspace(account:string) {
  if(account.startsWith('did:'))throw Error('DID storage requires an unlocked local wallet.')
}

export {zip,downloadName} from './drive-zip'
