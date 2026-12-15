// A human-operated role signs only the pinned site-shell job. The sole network
// action is an explicit submission of that command to the local wallet API.
import {strict as assert} from 'node:assert'
import {constants} from 'node:fs'
import {mkdir,open,rename,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {p256} from '@noble/curves/p256'
import type {Definition} from '../packages/cases/index.ts'
import {commandPath,publicKey,run,type Assignment,type Stage} from './factory-worker.ts'
import {hash} from './decisive-client.ts'

export type Policy=Pick<Assignment,'stage'|'origin'|'realm'|'caseId'|'commit'|'keys'>
type Job=Pick<Assignment,'head'|'revision'|'prior'>&{expectedHandoff?:string}
type Credentials=Pick<Assignment,'secret'|'exchange'|'stage'>
const stages=['implement','test','review']
const digest=/^sha256:[a-f0-9]{64}$/
const revision=/^[0-9a-f]{40}$/
async function load<T>(path:string,privateFile=false):Promise<T>{
  const file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const s=await file.stat()
    assert(s.isFile()&&s.size<=65536,'Expected a regular file up to 64 KiB')
    if(privateFile)assert((s.mode&0o077)===0&&s.nlink===1&&s.uid===process.getuid?.(),'Expected user-owned private file mode 0600')
    return JSON.parse(await file.readFile('utf8'))
  }finally{await file.close()}
}
const save=(path:string,value:unknown)=>writeFile(path,JSON.stringify(value,null,2)+'\n',{mode:0o600,flag:'wx'})
export async function definition(commit:string):Promise<Definition>{
  assert(revision.test(commit),'Use a full commit hash')
  const def:Definition=await Bun.file(join(import.meta.dir,'../examples/release.json')).json()
  def.object='factory'
  def.objective='Review the reproducible site shell at '+commit+' without publishing.'
  for(const action of def.actions)delete action.effect
  return def
}
export async function keygen(stage:Stage,path:string){
  assert(stages.includes(stage))
  const secret=()=>Buffer.from(p256.utils.randomPrivateKey()).toString('hex')
  const pair:Credentials={stage,secret:secret(),exchange:secret()}
  await save(path,pair)
  return {signing:publicKey(pair.secret),exchange:publicKey(pair.exchange)}
}
export async function perform(keyPath:string,policyPath:string,jobPath:string,out:string,model?:string){
  const {stage,secret,exchange}=await load<Credentials>(keyPath,true)
  const policy=await load<Policy>(policyPath,true)
  const {origin,realm,caseId,commit,keys}=policy
  assert(stages.includes(stage)&&stage===policy.stage,'Role mismatch')
  assert(revision.test(commit)&&/^http:\/\/localhost:\d+$/.test(origin)&&new URL(origin).origin===origin)
  for(const id of [realm,caseId])assert(/^[A-Za-z0-9_-]{1,128}$/.test(id))
  assert.deepEqual(Object.keys(keys).sort(),['implement','review','test'])
  for(const k of Object.values(keys)){
    for(const key of [k.signing,k.exchange]){
      assert(/^0[23][a-f0-9]{64}$/.test(key))
      p256.Point.fromHex(key).assertValidity()
    }
  }
  assert(!model||stage==='review')
  const job=await load<Job>(jobPath)
  const {head,revision:version,prior,expectedHandoff}=job
  assert(digest.test(head)&&Number.isSafeInteger(version)&&version>=1)
  assert.deepEqual(Object.keys(job).sort(),stage==='implement'?['head','revision']:['expectedHandoff','head','prior','revision'])
  if(stage!=='implement')assert(prior&&hash(prior)===expectedHandoff,'Mismatched handoff pin')
  await mkdir(out,{mode:0o700})
  const receipt=await run({stage,secret,exchange,model,commit,origin,realm,caseId,keys,head,revision:version,prior,dir:join(out,'shell')})
  if(receipt.outgoing){
    for(const peer of ['test','review'] as const)await save(join(out,peer+'.json'),receipt.outgoing[peer])
  }
  if(receipt.advisory)await save(join(out,'advisory.json'),{model,text:receipt.advisory})
  await save(join(out,'request.json'),receipt.request)
  // Publish only the complete response inside this fresh private directory.
  const temp=join(out,'.response-'+crypto.randomUUID())
  await save(temp,{request:receipt.request,manifest:receipt.manifest,outgoing:receipt.outgoing})
  await rename(temp,join(out,'response.json'))
  return {request:receipt.request,manifest:receipt.manifest,origin}
}
async function main(){
  const [op,...args]=Bun.argv.slice(2)
  if(op==='definition'&&args.length===1)return definition(args[0])
  if(op==='keygen'&&args.length===2)return keygen(args[0] as Stage,args[1])
  if(op!=='work'||args.length<4||!args.slice(4).every(opt=>opt==='--submit'||/^--model=[a-zA-Z0-9._:-]+$/.test(opt))){
    throw Error('Usage: definition COMMIT | keygen implement|test|review KEY | work KEY POLICY JOB OUT [--model=NAME] [--submit]')
  }
  const [key,policy,job,out,...opts]=args
  const {request,origin,manifest}=await perform(key,policy,job,out,opts.find(opt=>opt.startsWith('--model='))?.slice(8))
  if(!opts.includes('--submit'))return {manifest,submitted:false}
  const res=await fetch(origin+commandPath,{method:'POST',redirect:'error',proxy:false,signal:AbortSignal.timeout(30000),
    headers:{origin,'content-type':'application/json'},body:JSON.stringify(request)})
  if(!res.ok)throw Error('Machine command HTTP '+res.status+'. Check the journal before retrying.')
  const data=await res.json() as {realm:string,actor:{id:string},head:string}
  assert(data.actor.id===request.proof.userId&&digest.test(data.head))
  await save(join(out,'receipt.json'),data)
  return {manifest,submitted:true,head:data.head}
}
if(import.meta.main)try{
  console.log(JSON.stringify(await main(),null,2))
}catch(error){
  // Never print parsed private key data or request bytes in CLI diagnostics.
  console.error(error instanceof Error&&/^(Usage:|Machine command HTTP )/.test(error.message)?error.message:'Factory operation failed. Verify private file permissions, pinned inputs, role and output path.')
  process.exitCode=1
}
