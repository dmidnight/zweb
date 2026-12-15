// One fixed assignment in, one signed machine command out. No API credentials,
// parent session, repository script or deploy permission in this process.
import {strict as assert} from 'node:assert'
import {p256} from '@noble/curves/p256'
import {buildArtifact} from './factory-artifact.ts'
import {seal,open} from './factory-envelope.ts'
import {hash, signRequest} from './decisive-client.ts'
import {join} from 'node:path'

export type Stage='implement'|'test'|'review'
type Public={signing:string,exchange:string}
type PublicKeys=Record<Stage,Public>
export type Assignment={
  origin:string,realm:string,head:string,caseId:string,revision:number,stage:Stage,commit:string,keys:PublicKeys,
  secret:string,exchange:string,dir:string,model?:string,prior?:Handoff
}
type Handoff={context:string,signature:string}
export const publicKey=(key:string)=>Buffer.from(p256.getPublicKey(key,true)).toString('hex')
export const commandPath='/api/machine/command'

export async function run(job:Assignment){
  const {origin,realm,head,caseId,revision,stage,commit,keys,secret,exchange,dir,model,prior}=job
  assert(/^http:\/\/localhost:\d+$/.test(origin))
  assert(['implement','test','review'].includes(stage))
  assert.deepEqual(keys[stage],{signing:publicKey(secret),exchange:publicKey(exchange)})
  assert.equal(new Set(Object.values(keys).flatMap(k=>[k.signing,k.exchange])).size,6)
  const scope={origin,realm,caseId,commit,keys}
  const purpose=(recipient:Stage)=>hash(['zweb.factory.v1',scope,recipient])
  let candidate:unknown
  if(stage!=='implement'){
    assert(prior,'Missing encrypted candidate')
    const {context,signature}=prior
    assert(p256.verify(Buffer.from(signature,"hex"),Buffer.from(hash([purpose(stage),context]).slice(7),"hex"),Buffer.from(keys.implement.signing,"hex"),{lowS:true}),'Builder signature mismatch')
    candidate=open(exchange,keys.implement.exchange,purpose(stage),context)
  }
  const manifest=await buildArtifact(commit,dir)
  const handoff=(recipient:Stage)=>{
    const context=seal(exchange,keys[recipient].exchange,purpose(recipient),manifest)
    const signature=p256.sign(hash([purpose(recipient),context]).slice(7),secret,{lowS:true}).toCompactHex()
    return {context,signature}
  }
  const outgoing=stage==='implement'?{test:handoff('test'),review:handoff('review')}:undefined
  if(stage!=='implement')assert.deepEqual(manifest,candidate,'Rebuilt artifact differs')
  let findings:string[]=[]
  let advisory:string|undefined
  if(stage==='review'){
    const scripts:string[]=[]
    let privateReferrer=false
    const html=await Bun.file(join(dir,'index.html')).text()
    await new HTMLRewriter()
      .on('script',{element(el){scripts.push(el.getAttribute('src')??'inline')}})
      .on('meta[name="referrer"]',{element(el){privateReferrer=el.getAttribute('content')==='no-referrer'}})
      .transform(new Response(html)).text()
    assert.deepEqual(scripts,['./app.js'])
    assert(privateReferrer,'Missing no-referrer policy')
    findings=['Single local script reference','No-referrer metadata present']
    if(model){
      const {reviewModel}=await import('./factory-model.ts')
      advisory=await reviewModel(model,dir)
    }
  }
  const evidence=JSON.stringify({profile:'zweb.factory/1',commit,stage,...manifest,bun:Bun.version,
    ...(outgoing?{handoffs:{test:hash(outgoing.test),review:hash(outgoing.review)}}:{received:hash({context:prior!.context,signature:prior!.signature})}),
    findings,...(advisory?{model,advisoryDigest:hash(advisory)}:{})})
  const body={realm,head,id:crypto.randomUUID(),cmd:{type:'case.act',caseId,revision,action:stage,evidence}}
  return {request:signRequest(secret,origin,commandPath,body),manifest,outgoing,advisory}
}
if(import.meta.main){
  const job=await Bun.stdin.json() as Assignment
  console.log(JSON.stringify(await run(job)))
}
