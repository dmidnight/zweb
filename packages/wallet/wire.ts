// Shared credential-free HTTPS transport. Only explicitly portable routes
// may be addressed here. The caller verifies each signed response.
import {validOrigin} from './authority.ts'

type Body=Record<string,unknown>
const MiB=1024*1024
const replyLimit={
  info:4096,policy:6*MiB,list:8*MiB,read:46*MiB,start:1024,part:1024,cancel:1024,
  'lease/status':32768,'lease/order':16384,'lease/grant':4096,
  'lease/revoke':256,'lease/correct':16384,'lease/pay':16384,
  'directory/publish':3*MiB,'directory/resolve':3*MiB,'relay/put':128,'relay/get':9*MiB
}

// Permit retry/failover for availability issues only. Authentication errors,
// malformed responses and policy conflicts must remain visible to the caller.
export class ProviderUnavailable extends Error {
  constructor(readonly status?:number){
    super('DWN unavailable. Retry later.')
  }
}

function check(value:unknown,message='Invalid DWN reply.'):asserts value {
  if(!value)throw Error(message)
}
const object=(v:unknown):v is Body=>v!==null&&typeof v==='object'&&!Array.isArray(v)

// Count object properties on the wire independently of JSON.parse, which
// would otherwise silently discard duplicate properties before verification.
function parse(source:string,tokenLimit:number):Body {
  let quoted=false,fields=0,depth=0,tokens=0,start=0
  for(const match of source.matchAll(/["\\,:{}\[\]]/g)){
    check(++tokens<=tokenLimit)
    const c=match[0]
    if(!quoted){
      // JSON.parse can round a non-integral number onto a signed integer.
      // Only integer syntax is valid in these protocols.
      const token=source.slice(start,match.index).trim()
      if(token)check(/^(?:true|false|null|0|-?[1-9][0-9]{0,15})$/.test(token))
    }
    if(c==='"'){
      let i=match.index
      while(i>0&&source[i-1]==='\\')i--
      if((match.index-i)%2===0)quoted=!quoted
    }else if(!quoted){
      if(c===':')fields++
      if(c==='{'||c==='[')check(++depth<=20)
      if(c==='}'||c===']')depth--
    }
    if(!quoted)start=match.index+1
  }
  const result:unknown=JSON.parse(source,(_key,value)=>{
    if(typeof value==='number')check(Number.isSafeInteger(value)&&!Object.is(value,-0))
    if(object(value))fields-=Object.keys(value).length
    return value
  })
  check(fields===0&&object(result))
  return result
}

export async function post(origin:string,action:keyof typeof replyLimit,input:Body,signal?:AbortSignal):Promise<Body> {
  check(validOrigin(origin),'Expected an exact HTTPS origin or HTTP localhost.')
  check(typeof action==='string'&&Object.hasOwn(replyLimit,action),'Unknown wallet route.')
  signal?.throwIfAborted()
  const deadline=AbortSignal.timeout(action==='info'?5000:action.includes('/')&&!action.startsWith('lease/')?15000:90000)
  function offline():never {
    signal?.throwIfAborted()
    throw new ProviderUnavailable()
  }
  const response=await fetch(origin+'/api/edge/'+action,{
    method:'POST',mode:'cors',cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',
    redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(input),
    signal:signal?AbortSignal.any([signal,deadline]):deadline
  }).catch(offline)
  const settlement=action==='lease/pay'&&(response.status===402||response.status===202)
  if((response.status!==200&&!settlement)||response.redirected){
    await response.body?.cancel().catch(()=>{})
    if(response.status>=500||response.status===429)throw new ProviderUnavailable(response.status)
    const message=response.status===413?'DWN capacity or request size exceeded.':
      response.status===403?'DWN rejected device authorization.':'DWN request failed.'
    throw Object.assign(Error(message),{status:response.status})
  }
  const reader=response.body?.getReader()
  check(reader)
  const decoder=new TextDecoder('utf-8',{fatal:true})
  let size=0,source=''
  try{
    const limit=replyLimit[action]
    check(Number(response.headers.get('content-length'))<=limit,'DWN reply too large.')
    check(response.headers.get('content-type')?.split(';')[0].trim().toLowerCase()==='application/json')
    for(;;){
      const {done,value}=await reader.read().catch(offline)
      if(done)break
      size+=value.byteLength
      check(size<=limit,'DWN reply too large.')
      source+=decoder.decode(value,{stream:true})
    }
    source+=decoder.decode()
  }finally{
    await reader.cancel().catch(()=>{})
    reader.releaseLock()
  }
  let data:Body
  // A fragmented page can contain two signed 256-record projections for
  // each of its 100 rows, including the terminal part for each transfer.
  try{data=parse(source,action==='list'?524288:262144)}catch{throw Error('Invalid DWN reply.')}
  if(settlement&&response.status===402)
    throw Object.assign(Error('Payment required.'),{status:402,data})
  if(action==='lease/pay')check(response.status===202?data.status==='pending':data.status==='paid')
  return data
}
