// Outbound adapter. Fixed provider endpoints and message shapes. Never retry an uncertain POST.
import {closeSync, constants, fstatSync, openSync, readFileSync} from 'node:fs'
import {isAbsolute} from 'node:path'

type Fields=Record<string,unknown>
type Send=(url:string,init:RequestInit)=>Promise<Response>
function check(ok:unknown):asserts ok {if(!ok) throw Error('Delivery rejected')}
function object(value:unknown):Fields {
  check(value && typeof value==='object' && !Array.isArray(value))
  return value as Fields
}
function exact(fields:Fields,names:string){
  check(Object.keys(fields).sort().join(',')===names && !Object.keys(fields).some(k=>k.includes(',')))
}
function string(value:unknown,pattern:RegExp){
  check(typeof value==='string' && value.length<=512 && !/[\u0000-\u001f\u007f]/.test(value) && pattern.test(value))
  return value
}
const mailbox=/^[a-zA-Z0-9_+][a-zA-Z0-9_.+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/
const number=/^\+[1-9]\d{7,14}$/
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const basic=(raw:string)=>'Basic '+Buffer.from(raw).toString('base64')

export function privateConfig(file:string){
  check(isAbsolute(file))
  const fd=openSync(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const s=fstatSync(fd)
    check(s.isFile() && s.uid===process.getuid?.() && s.nlink===1 && !(s.mode&0o077) && s.size<=8192)
    return object(JSON.parse(readFileSync(fd,'utf8')))
  }finally{closeSync(fd)}
}

export async function deliver(input:unknown,config:unknown,send:Send,now=Date.now()){
  const data=object(input), providers=object(config)
  exact(data,'address,channel,code,expiresAt,id,version')
  check(data.version===1)
  const channel=string(data.channel,/^(EmailReceipt|SmsReceipt|WhatsAppReceipt|PostalReceipt)$/)
  const provider=object(providers[channel])
  const code=string(data.code,/^\d{8}$/), id=string(data.id,uuid)
  const expiresAt=string(data.expiresAt,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
  const remaining=Date.parse(expiresAt)-now
  check(remaining>0 && remaining<=(channel==='PostalReceipt'?21*86400000:600000) && new Date(expiresAt).toISOString()===expiresAt)
  const text='Your Zweb verification code is '+code+'. Expires '+expiresAt+'. Do not share it. Ignore if unrequested.'
  let url:string, body:string, auth:string
  const headers:Record<string,string>={'Content-Type':'application/json','Idempotency-Key':id}
  switch(channel){
    case 'EmailReceipt':{
      exact(provider,'from,key')
      const to=string(data.address,mailbox),from=string(provider.from,mailbox)
      check(!to.includes('..') && to.length<=254)
      auth='Bearer '+string(provider.key,/^re_[A-Za-z0-9_-]{12,}$/)
      url='https://api.resend.com/emails'
      body=JSON.stringify({from,to:[to],subject:'Zweb verification code',text})
      break
    }
    case 'SmsReceipt':
    case 'WhatsAppReceipt':{
      const wa=channel==='WhatsAppReceipt'
      exact(provider,wa?'account,from,key,prefixes,secret,template':'account,from,key,prefixes,secret')
      const account=string(provider.account,/^AC[\da-fA-F]{32}$/)
      const key=string(provider.key,/^SK[\da-fA-F]{32}$/)
      const from=string(provider.from,number),to=string(data.address,number)
      check(Array.isArray(provider.prefixes) && provider.prefixes.some(prefix=>to.startsWith(string(prefix,/^\+[1-9]\d{0,13}$/))))
      auth=basic(key+':'+string(provider.secret,/^[!-~]{16,128}$/))
      url='https://api.twilio.com/2010-04-01/Accounts/'+account+'/Messages.json'
      delete headers['Idempotency-Key']
      headers['Content-Type']='application/x-www-form-urlencoded'
      body=new URLSearchParams(wa?{
        To:'whatsapp:'+to,From:'whatsapp:'+from,ContentSid:string(provider.template,/^HX[\da-fA-F]{32}$/),
        ContentVariables:JSON.stringify({'1':code})
      }:{To:to,From:from,Body:text}).toString()
      break
    }
    case 'PostalReceipt':{
      exact(provider,'from,key,template')
      const parts=string(data.address,/^[a-zA-Z0-9 ,.'#/-]{8,300}$/).split(',').map(x=>x.trim())
      const [address_line1,address_city,address_state,address_zip,country]=parts
      check(parts.length===5 && country==='US' && address_line1.length>0 && address_line1.length<=64 &&
        address_city.length>0 && address_city.length<=200 && /^[A-Z]{2}$/.test(address_state) && /^\d{5}(-\d{4})?$/.test(address_zip))
      const to={name:'Current Resident',address_line1,address_city,address_state,address_zip,address_country:'US'}
      const from=string(provider.from,/^adr_[a-zA-Z0-9]+$/),file=string(provider.template,/^tmpl_[a-zA-Z0-9]+$/)
      auth=basic(string(provider.key,/^live_[a-zA-Z0-9_-]{12,}$/)+':')
      url='https://api.lob.com/v1/letters'
      headers['Lob-Version']='2024-01-01'
      body=JSON.stringify({to,from,file,color:false,use_type:'operational',merge_variables:{code,expiresAt}})
      break
    }
    default: throw Error('Unsupported channel')
  }
  headers.Authorization=auth
  const response=await send(url,{method:'POST',headers,body,redirect:'error',signal:AbortSignal.timeout(7500)})
  check(response.ok && !response.redirected)
  const record=object(await response.json())
  if(channel==='EmailReceipt') string(record.id,/^[\da-fA-F-]{36}$/)
  else if(channel==='PostalReceipt'){
    string(record.id,/^ltr_[\da-zA-Z]+$/)
    check(record.deleted!==true)
  }else{
    string(record.sid,/^(SM|MM)[\da-fA-F]{32}$/)
    check(['accepted','queued','sending','sent','delivered'].includes(String(record.status)) && record.error_code==null)
  }
}

if(import.meta.main){
  try{
    check(!process.stdin.isTTY)
    const args=Bun.argv.slice(2)
    check(args.length===0 || args.length===2 && args[0]==='--config')
    const config=privateConfig(args[1]??'/etc/zweb/contact.json')
    const line=await Bun.stdin.text()
    check(Buffer.byteLength(line)<=2048 && /^[^\r\n]+\n$/.test(line))
    await deliver(JSON.parse(line),config,(url,init)=>fetch(url,init))
  }catch{process.exitCode=1}
}
