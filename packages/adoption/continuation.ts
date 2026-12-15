// A destination exclusively for accepting review responsibility. No action
// in this receiver can disburse funds, publish a process or inherit a session.
import {createHash,createPublicKey,verify} from 'node:crypto'
import {join} from 'node:path'
import {lstatSync,openSync,readFileSync,writeFileSync,linkSync,unlinkSync,fsyncSync,closeSync} from 'node:fs'
import {randomUUID} from 'node:crypto'

import type {Data} from '../types.ts'
type PriorReport={targetRealm:string,sourceRealm:string,cutoff:string,head:string,duties:{source:string,key:string}[]}
type Signed={body:Data,signature:string}
type Acceptance={mandate:Signed&{publicKey:JsonWebKey},acceptance:Signed}
type Receipt={operation:string,assignment:Acceptance,dispatch:false,acceptedAt:string}
function check(ok:unknown,msg:string):asserts ok {if(!ok)throw Error(msg)}
const sorted=(x:unknown):unknown=>Array.isArray(x)?x.map(sorted):x&&typeof x==='object'
  ?Object.fromEntries(Object.keys(x).sort().map(k=>[k,sorted((x as Data)[k])])):x
const bytes=(x:unknown)=>Buffer.from(JSON.stringify(sorted(x)))
const digest=(x:unknown)=>createHash('sha256').update(bytes(x)).digest('hex')
function key(raw:JsonWebKey){
  check(raw?.kty==='EC'&&raw.crv==='P-256'&&typeof raw.x==='string'&&typeof raw.y==='string'&&!raw.d,'Expected a P-256 public key.')
  const out={kty:'EC',crv:'P-256',x:raw.x,y:raw.y}
  check(digest(out)===digest(raw),'Use only kty, crv, x and y for the receiver key.')
  return out
}
export const receiverId=(publicKey:JsonWebKey)=>'review-'+digest(key(publicKey))
function authenticate(doc:Signed,publicKey:JsonWebKey){
  const ok=verify('sha256',bytes(doc.body),{key:createPublicKey({key:key(publicKey),format:'jwk'}),dsaEncoding:'ieee-p1363'},Buffer.from(doc.signature,'base64url'))
  check(ok,'Signature does not match fresh authority.')
}
function exact(value:unknown,names:string){
  check(value&&Object.keys(value).sort().join(',')===names.split(' ').sort().join(','),'Unsupported fields or operation.')
}
const timestamp=(s:unknown):s is string=>typeof s==='string'&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString()===s

// The CLI invokes this only after independent source journal verification.
// Give the receiving installation one private, durable, non-replicated directory.
export function acceptReview(report:PriorReport,input:unknown,dir:string):Receipt{
  const request=input as Acceptance
  const stat=lstatSync(dir)
  check(stat.isDirectory() && (stat.mode&0o077)===0 && stat.uid===process.getuid?.(),'Receiver requires an owner-only directory.')
  exact(request,'mandate acceptance')
  const {mandate,acceptance}=request
  exact(mandate,'publicKey body signature')
  exact(acceptance,'body signature')
  const m=mandate.body,a=acceptance.body
  exact(m,'type head receiver source key reviewer from until')
  exact(a,'type mandate at')
  check(m.type==='review.assign.v1'&&a.type==='review.accept.v1','This receiver can only accept fresh review assignments.')
  check(receiverId(mandate.publicKey)===report.targetRealm&&m.receiver===report.targetRealm&&m.head===report.head,
    'Mandate names the wrong receiver or cutoff.')
  check(report.duties.some(d=>d.source===m.source&&d.key===m.key),'Unknown transferred duty.')
  const reviewer=m.reviewer as JsonWebKey
  check(receiverId(reviewer)!==m.receiver,'Reviewer must be independent of custodian.')
  authenticate(mandate,mandate.publicKey)
  check(a.mandate==='sha256:'+digest(m),'Acceptance does not match assignment.')
  authenticate(acceptance,reviewer)
  const now=new Date().toISOString()
  check(timestamp(m.from)&&timestamp(m.until)&&timestamp(a.at)&&report.cutoff<=m.from&&m.from<=a.at&&a.at<=now&&now<m.until&&
    Date.parse(m.until)-Date.parse(m.from)<=86400000,'Fresh assignment, acceptance and unexpired review authority required.')
  const operation=digest([report.targetRealm,report.sourceRealm,m.source,m.key])
  const receipt:Receipt={operation,assignment:request,dispatch:false,acceptedAt:now}
  const file=join(dir,operation+'.json'),temp=join(dir,randomUUID())
  const fd=openSync(temp,'wx',0o600)
  try{
    try {writeFileSync(fd,bytes(receipt));fsyncSync(fd)} finally {closeSync(fd)}
    try{linkSync(temp,file)}
    catch(e){
      if(!(e instanceof Error && "code" in e)||e.code!=='EEXIST')throw e
      const prior:Receipt=JSON.parse(readFileSync(file,'utf8'))
      check(prior.operation===operation&&digest(prior.assignment)===digest(request)&&prior.dispatch===false,
        'Review already assigned. Conflicting request rejected.')
      return prior
    }
    const directory=openSync(dir,'r')
    try{fsyncSync(directory)}finally{closeSync(directory)}
    return receipt
  }finally{unlinkSync(temp)}
}
