// Use only for new wire profiles. Never re-encode historical signed records.
import {sha256} from '@noble/hashes/sha256'

const utf8=new TextEncoder()
function check(ok:unknown):asserts ok {
  if(!ok)throw Error('Invalid canonical wire document')
}
function quote(s:string){
  check(!/[\ud800-\udfff]/u.test(s))
  return JSON.stringify(s)
}
function canonical(v:unknown,depth:number):string {
  check(depth<=64)
  if(typeof v==='string')return quote(v)
  if(v===null||typeof v==='boolean')return JSON.stringify(v)
  if(typeof v==='number'){
    check(Number.isSafeInteger(v))
    return String(v)
  }
  if(Array.isArray(v))return '['+v.map(item=>canonical(item,depth+1)).join(',')+']'
  check(typeof v==='object')
  const obj=v as Record<string,unknown>
  // Build manually since JSON.stringify(object) reorders array-index keys.
  return '{'+Object.keys(obj).sort().map(k=>quote(k)+':'+canonical(obj[k],depth+1)).join(',')+'}'
}

// Callers supply the expected domain from local policy. Round-trip equality
// rejects duplicate names, alternate escapes and noncanonical numbers.
export function wireDigest(profile:string,raw:Uint8Array):string {
  check(typeof profile==='string'&&profile.length<=128&&/^[a-z][a-z0-9.-]*\/[1-9][0-9]*$/.test(profile))
  check(raw instanceof Uint8Array&&raw.byteLength<=1_048_576)
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw)
  const body:unknown=JSON.parse(text)
  check(body!==null&&typeof body==='object'&&!Array.isArray(body))
  check(!Object.hasOwn(body,'profile')||(body as Record<string,unknown>).profile===profile)
  const bytes=utf8.encode(canonical(body,0))
  check(bytes.length===raw.length&&bytes.every((b,i)=>b===raw[i]))
  const hash=sha256.create().update(utf8.encode(profile+'\0')).update(bytes).digest()
  return 'sha256:'+Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('')
}
