import {createHash,generateKeyPairSync,randomBytes,sign,randomUUID} from 'node:crypto'
import {p256} from '@noble/curves/p256'
import {bytesToHex} from '@noble/hashes/utils'

import type {Book} from '../packages/kernel/index.ts'
import type {LiveState} from '../packages/kernel/live.ts'
export type Fields = Record<string,unknown>
export type Ticket = {requestId:string,options:{user?:{id:string},challenge:string}}
const sha=(bytes:string|Buffer)=>createHash('sha256').update(bytes).digest()
export const hash=(value:unknown)=>'sha256:'+sha(JSON.stringify(value,(_,v)=>
  v && typeof v==='object'&&!Array.isArray(v)
    ?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v)).toString('hex')
const fromHex=(value:string)=>Buffer.from(value,'hex')
const encode=(bytes:Buffer)=>bytes.toString('base64url')

// Fixed CBOR shape for synthetic CTAP2 ES256 keys and none attestation.
// No server encoder, authentication bypass or installed browser key is used.
function authenticator(origin:string){
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'})
  const {x,y}=publicKey.export({format:'jwk'})
  if(!x||!y)throw Error('Missing public coordinates')
  const cose=Buffer.concat([fromHex('a5010203262001215820'),Buffer.from(x,'base64url'),fromHex('225820'),Buffer.from(y,'base64url')])
  const raw=randomBytes(32),id=encode(raw)
  let userHandle=''
  return ({requestId,options}:Ticket)=>{
    const create=!!options.user
    const client=Buffer.from(JSON.stringify({type:create?'webauthn.create':'webauthn.get',challenge:options.challenge,origin}))
    const authenticatorData=Buffer.concat([sha(new URL(origin).hostname),Buffer.from([create?69:5,0,0,0,0])])
    const response:Record<string,string>={clientDataJSON:encode(client)}
    if(options.user){
      userHandle=options.user.id
      const data=Buffer.concat([authenticatorData,Buffer.alloc(16),Buffer.from([0,32]),raw,cose])
      if(data.length>255)throw Error('Unexpected ES256 attestation length')
      response.attestationObject=encode(Buffer.concat([fromHex('a363666d74646e6f6e656761747453746d74a068617574684461746158'),Buffer.of(data.length),data]))
    }else{
      response.userHandle=userHandle
      response.authenticatorData=encode(authenticatorData)
      response.signature=encode(sign('sha256',Buffer.concat([authenticatorData,sha(client)]),privateKey))
    }
    return {requestId,response:{type:'public-key',id,rawId:id,response,clientExtensionResults:{}}}
  }
}
export function signRequest(privateKey:string,origin:string,path:string,body:Fields){
  const publicKey=bytesToHex(p256.getPublicKey(privateKey,true))
  const expiresAt=new Date(Date.now()+90000).toISOString()
  const fields=path==='/api/machine/command'?body:{...body,nonce:randomUUID()}
  const digest=hash(['web5.machine.v1',origin,path,fields,expiresAt])
  const signature=p256.sign(digest.slice(7),privateKey,{lowS:true}).toCompactHex()
  return {...fields,proof:{type:'web5.machine.v1',userId:'machine:'+hash(publicKey).slice(7),publicKey,digest,origin,expiresAt,signature}}
}

type User={id:string,devices:{fingerprint:string}[]}
type Org={book:Book<LiveState>}
type ResponseAt<P extends string>=P extends '/api/org/invite'?{token:string}:
  P extends '/api/org/read'|'/api/org/create'|'/api/org/join'|'/api/org/command'?Org:
  P extends '/api/auth/approve/options'?Ticket:
  P extends '/api/auth/approve/verify'?{approvalId:string}:
  P extends '/api/auth/register/verify'|'/api/auth/login/verify'|'/api/session'?{user:User}:
  P extends '/api/machine/command'?{realm:string,actor:{id:string},head:string}:Fields
export function client(origin:string){
  if(new URL(origin).hostname!=='localhost')throw Error('Test clients require localhost')
  let cookie=''
  const credential=authenticator(origin)
  async function post<P extends string>(path:P,input:Fields={}){
    const res=await fetch(origin+path,{method:'POST',headers:{'Content-Type':'application/json',origin,cookie},body:JSON.stringify(input),redirect:'error'})
    const next=res.headers.get('set-cookie')
    if(next)cookie=next.split(';')[0]
    const data=await res.json() as Fields
    if(!res.ok)throw Error([path,(input.cmd as Fields)?.type??'',res.status,data.error].join(' '))
    return data as ResponseAt<P>
  }
  const auth=async<K extends string>(kind:K,fields:Fields={})=>{
    const url='/api/auth/'+kind
    const ticket=await post(url+'/options',fields)
    return post(`/api/auth/${kind}/verify` as const,credential(ticket as Ticket))
  }
  const signed=async<P extends string>(op:P,input:Fields)=>{
    const path=(op.startsWith('/')?op:'/api/org/'+op) as P extends `/${string}`?P:`/api/org/${P}`
    const canonical=path==='/api/org/join'?{tokenHash:hash(input.token)}:input
    const {approvalId}=await auth('approve',{digest:hash(['web5.command.v1',path,canonical])})
    return post(path,{...input,approvalId})
  }
  return {post,auth,signed,credential}
}
export type Wallet=ReturnType<typeof client>&{id:string}
export type Worker={secret:string}
export type Send=(actor:Wallet|Worker,cmd:Fields)=>Promise<void>
