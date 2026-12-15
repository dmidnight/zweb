// Exercise real work on an immutable site revision in a disposable local realm.
// Passkeys simulate sponsors here. No real deployment is a permitted action.
import {strict as assert} from 'node:assert'
import {execFileSync} from 'node:child_process'
import {mkdtemp,rm,readFile,writeFile,lstat} from 'node:fs/promises'
import {join} from 'node:path'
import {p256} from '@noble/curves/p256'
import {launchLocal} from './local.ts'
import {client,hash,signRequest,type Fields,type Wallet} from './decisive-client.ts'
import {commandPath,publicKey,type run,type Stage,type Assignment} from './factory-worker.ts'
import {verifyPasskeys} from '../apps/verifier/passkey.ts'
import {replay} from '../packages/kernel/live.ts'
import {definition as processFor} from './factory-operator.ts'

const args=Bun.argv.slice(2)
assert(args.every(arg=>arg==='--optimized'||arg.startsWith('--operators=/')||/^--commit=[0-9a-f]{40}$/.test(arg)||/^--model=[a-zA-Z0-9._:-]+$/.test(arg)),
  'Usage: bun scripts/factory.ts [--optimized] [--commit=<full hash>] [--model=<installed local Ollama model>]')
const commit=args.find(a=>a.startsWith('--commit='))?.slice(9)??execFileSync('git',['rev-parse','HEAD'],{cwd:import.meta.dir,encoding:'utf8'}).trim()
const model=args.find(a=>a.startsWith('--model='))?.slice(8)
const operators=args.find(arg=>arg.startsWith('--operators='))?.slice(12)
if (operators) {
  const permissions=await lstat(operators)
  assert(!model && permissions.isDirectory() && !(permissions.mode&0o077) && permissions.uid===process.getuid?.(),
    'Use a private operator exchange directory, with any model configured by its own worker')
}
const binary=join(import.meta.dir,'../backend/target',args.includes('--optimized')?'release':'debug','web5')
const env={PATH:process.env.PATH}
const secret=()=>Buffer.from(p256.utils.randomPrivateKey()).toString('hex')
const pair=()=>({secret:secret(),exchange:secret()})
const keys={implement:pair(),test:pair(),review:pair()}
const pub=(stage:Stage)=>({signing:publicKey(keys[stage].secret),exchange:publicKey(keys[stage].exchange)})
const stages:Stage[]=['implement','test','review']
const workers={} as Assignment['keys']
async function readMessage(file:string) {
  const path=join(operators!,file)
  const stat=await lstat(path)
  assert(stat.isFile()&&stat.size<=65536 && stat.nlink===1,'Expected a bounded operator message')
  return JSON.parse(await readFile(path,'utf8'))
}
for (const stage of stages) {
  const key=operators ? await readMessage(stage+'.public.json') : pub(stage)
  assert.deepEqual(Object.keys(key).sort(),['exchange','signing'])
  for (const k of [key.signing,key.exchange]) {
    assert(/^0[23][a-f0-9]{64}$/.test(k))
    p256.Point.fromHex(k).assertValidity()
  }
  workers[stage]=key
}
assert.equal(new Set(stages.flatMap(s=>Object.values(workers[s]))).size,6)
const role={implement:'developer',test:'runner',review:'reviewer'}
const root=await mkdtemp('/tmp/zweb-factory-')
const output=await mkdtemp('/tmp/zweb-evidence-')
const write=(file:string,data:unknown)=>writeFile(join(output,file+'.json'),JSON.stringify(data,null,2),{mode:0o600,flag:'wx'})
const definition=await processFor(commit)

async function operate(origin:string){
  const actors:Record<string,string[]>={}
  async function enroll(name:string):Promise<Wallet>{
    const c=client(origin)
    const {user}=await c.auth('register',{name:'Local validation '+name})
    actors[user.id]=[user.devices[0].fingerprint]
    return {...c,id:user.id}
  }
  const owner=await enroll('owner')
  let {book}=await owner.signed('create',{name:'Site reproducibility'})
  const {realm}=book
  const fingerprint=hash(book.publicKey)
  async function joinRole(role:string){
    const account=await enroll(role)
    const {token}=await owner.signed('invite',{realm,head:book.head,roles:[role]})
    book=(await account.signed('join',{token})).book
    return account
  }
  const reviewer=await joinRole('reviewer')
  const publisher=await joinRole('publisher')
  const auditor=await joinRole('director')
  const controller={implement:reviewer,test:publisher,review:auditor}
  const send=async(actor:Wallet,cmd:Fields)=>{
    book=(await actor.signed('command',{realm,id:crypto.randomUUID(),head:book.head,cmd})).book
  }
  const caseId='site-'+commit
  for(const stage of stages){
    await send(owner,{type:'delegate.grant',name:'Site '+stage,kind:stage==='test'?'system':'agent',
      publicKey:workers[stage].signing,roles:[role[stage]],controller:controller[stage].id,provider:'local',
      expiresAt:new Date(Date.now()+900000).toISOString(),scope:{missionIds:[],caseIds:[caseId],actions:['case.act'],maxCost:0}})
  }
  const draftId='site-review'
  await send(owner,{type:'design.draft',draftId,definition,process:'factory'})
  const next=(actor:Wallet,type:string,extra:Fields={})=>{
    const {revision,packet}=book.state.designer.drafts[0]
    return send(actor,{type:'design.'+type,draftId,revision,packet,...extra})
  }
  await next(owner,'simulate')
  const decision={decision:'accept',note:'Validate pinned build without deployment rights.'}
  await assert.rejects(next(owner,'review',decision),/independent/i)
  await next(reviewer,'review',decision)
  await next(publisher,'approve')
  await next(publisher,'activate')
  await send(owner,{type:'case.open',process:'factory',caseId,title:definition.objective})
  const item=()=>book.state.cases.items[0]
  const attempt=(stage:Stage,id:string)=>client(origin).post(commandPath,signRequest(keys[stage].secret,origin,commandPath,
    {realm,id:crypto.randomUUID(),head:book.head,cmd:{type:'case.act',caseId:id,revision:item().revision,action:stage,evidence:'Probe'}}))
  if(!operators) await assert.rejects(attempt('implement','outside'),/403/)
  type Receipt=Awaited<ReturnType<typeof run>>
  let candidate:Receipt|undefined
  for(const stage of stages){
    const job:Assignment={stage,realm,commit,origin,head:book.head,caseId,revision:item().revision,
      keys:workers,...keys[stage],dir:join(output,stage),
      ...(stage==='implement'?{}:{prior:candidate!.outgoing![stage]}),
      ...(stage==='review'&&model?{model}:{})}
    let receipt:Receipt
    if(operators){
      // No operator key or unauthenticated command crosses the exchange.
      const offer=(part:string,value:unknown)=>writeFile(join(operators,stage+'.'+part+'.json'),JSON.stringify(value,null,2),{mode:0o600,flag:'wx'})
      await offer('policy',{stage,origin,realm,caseId,commit,keys:workers})
      await offer('job',{head:job.head,revision:job.revision,...(job.prior?{prior:job.prior,expectedHandoff:hash(job.prior)}:{})})
      const path=stage+'.out/response.json'
      console.error('Waiting for',path)
      const until=Date.now()+240000
      while(!await Bun.file(join(operators,path)).exists()){
        if(Date.now()>until) throw Error('Operator timed out: '+stage)
        await Bun.sleep(250)
      }
      receipt=await readMessage(path)
      const request=receipt.request as unknown as Fields & {proof:Fields,cmd:Fields}
      assert(request.proof.publicKey===workers[stage].signing && request.realm===realm && request.head===book.head)
      assert(request.cmd.type==='case.act' && request.cmd.caseId===caseId && request.cmd.action===stage && request.cmd.revision===job.revision)
    }else{
      const data=execFileSync(process.execPath,['--no-env-file','--no-install',join(import.meta.dir,'factory-worker.ts')],{
        cwd:root,env,input:JSON.stringify(job),timeout:240000,maxBuffer:1<<20,encoding:'utf8'})
      receipt=JSON.parse(data) as Receipt
    }
    if(stage==='implement')candidate=receipt
    assert.deepEqual(receipt.manifest,candidate!.manifest)
    const result=await client(origin).post(commandPath,receipt.request)
    book=(await owner.post('/api/org/read',{realm})).book
    assert.equal(result.head,book.head)
    const fact=item().facts[stage]
    const grantId='machine:'+hash(workers[stage].signing).slice(7)
    assert.equal(fact.actor,grantId)
    const evidence=JSON.parse(fact.evidence)
    assert.equal(evidence.profile,'zweb.factory/1')
    assert.equal(evidence.stage,stage)
    assert.equal(evidence.source,receipt.manifest.source)
    assert.equal(evidence.bytes,receipt.manifest.bytes)
    if(stage==='implement') {
      for(const peer of ['test','review'] as const)assert.equal(evidence.handoffs[peer],hash(receipt.outgoing![peer]))
    }
    assert.equal(evidence.commit,commit)
    assert.equal(evidence.artifact,candidate!.manifest.artifact)
    if(stage!=='implement'){
      const builder=JSON.parse(item().facts.implement.evidence)
      assert.equal(evidence.received,builder.handoffs[stage])
    }
    if(stage==='review'&&model){
      assert(receipt.advisory)
      assert.equal(evidence.advisoryDigest,hash(receipt.advisory))
      await write('advisory',{model,text:receipt.advisory})
    }
    await send(owner,{type:'delegate.revoke',grantId})
    if(!operators) await assert.rejects(attempt(stage,caseId),/403/)

  }
  const evidence=hash(stages.map(stage=>item().facts[stage]))
  await send(owner,{type:'case.act',caseId,revision:item().revision,action:'authorize',evidence:'Local validation only '+evidence})
  assert.equal(item().status,'completed')
  assert.equal(item().effects.length,0)
  const {pin:witness}=JSON.parse(await readFile(join(root,'db-witness-ipc','s.client'),'utf8'))
  const pins={witness,actors,fingerprint,head:book.head}
  const audit=replay(book,fingerprint,book.head)
  assert(audit.valid,audit.error)
  const approvals=await verifyPasskeys(book,origin,pins)
  await write('journal',book)
  await write('pins',pins)
  await write('approvals',approvals)
  const native=JSON.parse(execFileSync(binary,['verify',join(output,'journal.json'),fingerprint,book.head,witness],{env,encoding:'utf8'}))
  assert(native.valid&&native.replayed&&native.witnessVerified&&native.head===book.head)
  const result={profile:'zweb.factory/1',origin,realm,caseId,commit,head:book.head,workers,...candidate!.manifest,
    localTestPasskeys:true,independentOperators:false,externalEffects:0,revocationChecks:operators?0:3,operatorHandoffs:!!operators,model:model??null,native}
  await write('result',result)
  console.log(JSON.stringify({output,...result}))
}

try{
  const service=await launchLocal({binary,port:0,reuse:false,build:false,dataDir:join(root,'db'),env})
  try{await operate(service.url)}finally{await service.close()}
}finally{
  await rm(root,{recursive:true,force:true})
}
