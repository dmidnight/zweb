// One fixed assignment in, one signed machine command out. No API credentials,
// parent session, repository script or deploy permission in this process.
import {strict as assert} from 'node:assert'
import {hash} from '../packages/kernel/index.ts'
import {buildArtifact} from './factory-artifact.ts'
import {seal,open,publicPair,checkPeer,type Public,type Handoff} from './factory-envelope.ts'
import {signRequest} from './workload.ts'
import {join} from 'node:path'

export type Stage='implement'|'test'|'review'
type PublicKeys=Record<Stage,Public>
export type Assignment={
  origin:string,realm:string,head:string,caseId:string,revision:number,stage:Stage,commit:string,keys:PublicKeys,
  secret:string,exchange:string,dir:string,model?:string,prior?:Handoff
}
export const commandPath='/api/machine/command'

export async function run(job:Assignment){
  const {origin,realm,head,caseId,revision,stage,commit,keys,secret,exchange,dir,model,prior}=job
  assert(/^http:\/\/localhost:\d+$/.test(origin))
  assert(['implement','test','review'].includes(stage))
  const own={secret,exchange}
  assert.deepEqual(Object.keys(keys).sort(),['implement','review','test'])
  for(const peer of Object.values(keys))checkPeer(peer)
  assert.deepEqual(keys[stage],publicPair(own))
  assert.equal(new Set(Object.values(keys).flatMap(k=>[k.signing,k.exchange])).size,6)
  const scope={origin,realm,caseId,commit,keys}
  const purpose=(recipient:Stage)=>hash(['zweb.factory.v1',scope,recipient])
  let candidate:unknown
  if(stage!=='implement'){
    assert(prior,'Missing encrypted candidate')
    candidate=open(own,keys.implement,purpose(stage),prior)
  }
  const manifest=await buildArtifact(commit,dir)
  const handoff=(recipient:Stage)=>seal(own,keys[recipient],purpose(recipient),manifest)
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
