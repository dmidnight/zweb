// Discovery and freshness are caller policies. A valid prefix alone never
// proves that a later event does not exist elsewhere.
import {verify,type Bundle} from './index.ts'

export type Resolution =
  | {status:'self-certified', bundle:Bundle, head:string, invalid:number}
  | {status:'conflicted'|'stale'|'unavailable', bundle?:never, head?:never, invalid:number}

export function resolve(did:string,candidates:unknown[],trustedHead?:string):Resolution {
  let best:Bundle|undefined, head='', invalid=0, conflict=false
  for(const candidate of candidates){
    try{
      const {did:subject,head:tip}=verify(candidate)
      if(subject!==did){invalid++;continue}
      const bundle=candidate as Bundle
      // The signed event bytes determine identity, not the signature bytes.
      // Compare all histories before checking the pin so it can't hide forks.
      if(best){
        const limit=Math.min(best.events.length,bundle.events.length)
        for(let i=0;i<limit;i++){
          if(best.events[i].raw!==bundle.events[i].raw){conflict=true;break}
        }
        if(best.events.length>=bundle.events.length)continue
      }
      best=bundle
      head=tip
    }catch{invalid++}
  }
  if(conflict)return {status:'conflicted',invalid}
  if(!best)return {status:'unavailable',invalid}
  if(trustedHead!==undefined && !best.events.some(e=>JSON.parse(e.raw).d===trustedHead)){
    return {status:'stale',invalid}
  }
  return {status:'self-certified',bundle:structuredClone(best),head,invalid}
}

const maxBytes=1024*1024
// Browser only. Call on an explicit user choice, never on a URL taken from
// a credential or a resolution response. The mirror can observe the request.
export async function fetchBundle(url:string,did:string):Promise<Bundle>{
  const target=new URL(url)
  if(target.username||target.password||target.hash||
    !(target.protocol==='https:' || target.protocol==='http:' && target.hostname==='localhost')){
    throw Error('Choose an HTTPS mirror or local development URL.')
  }
  if(!/^did:zweb:solo:I[A-P][A-Za-z0-9_-]{42}$/.test(did))throw Error('Invalid Zweb solo identifier.')
  const response=await fetch(target,{
    credentials:'omit',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',
    signal:AbortSignal.timeout(10000)
  })
  const reader=response.body?.getReader()
  if(!reader)throw Error('Missing mirror response.')
  let size=0, source=''
  const decoder=new TextDecoder('utf-8',{fatal:true})
  try{
    if(response.status!==200||response.redirected)throw Error('Mirror request failed.')
    if(Number(response.headers.get('content-length'))>maxBytes)throw Error('History exceeds 1 MiB.')
    for(;;){
      const {done,value}=await reader.read()
      if(done)break
      size+=value.byteLength
      if(size>maxBytes)throw Error('History exceeds 1 MiB.')
      source+=decoder.decode(value,{stream:true})
    }
    source+=decoder.decode()
  }finally{
    await reader.cancel().catch(()=>{})
    reader.releaseLock()
  }
  const candidate:unknown=JSON.parse(source)
  if(verify(candidate).did!==did)throw Error('Mirror returned another identity.')
  const bundle=candidate as Bundle
  // verify enforces exactly three envelope fields and two per entry. Count
  // keys before JSON duplicate collapse, skipping strings (including raw).
  const fields=source.replace(/"(?:[^"\\]|\\.)*"/g,'').split(':').length-1
  if(fields!==3+2*bundle.events.length)throw Error('Duplicate JSON property.')
  return bundle
}
