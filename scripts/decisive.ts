// Deliberately never accept an external application origin, signing key or database.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtemp,rm,readFile,writeFile,chmod} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createHash,randomUUID} from 'node:crypto'
import {p256} from '@noble/curves/p256'
import {keypair,type Book} from '../packages/kernel/index.ts'
import {replay,type LiveState} from '../packages/kernel/live.ts'
import {verifyPasskeys} from '../apps/verifier/passkey.ts'
import {launchLocal} from './local.ts'
import {hash as digest,client,signRequest,type Wallet,type Worker,type Send,type Fields} from './decisive-client.ts'

const binary=join(import.meta.dir,'../backend/target',process.argv.includes('--optimized')?'release':'debug','web5')
const domains=['release','permit','purchase'] as const
type Domain=typeof domains[number]
type Receiver=Awaited<ReturnType<typeof fixture>>
type Delegate=(role:string,kind:string,controller:Wallet,actions?:string[])=>Promise<Worker>
const hash=(bytes:Buffer)=>createHash('sha256').update(bytes).digest()
async function exercise(domain:Domain,dir:string,origin:string,receiver:Receiver,witness:string){
  const definition=JSON.parse(await readFile(new URL('../examples/'+domain+'.json',import.meta.url),'utf8'))
  let concurrency
  const actors:Record<string,string[]>={}
  async function register(role:string){
    const c=client(origin)
    const {user}=await c.auth('register',{name:'Acceptance '+role})
    actors[user.id]=[user.devices[0].fingerprint]
    return {...c,id:user.id}
  }
  const owner=await register('owner')
  let {book}:{book:Book<LiveState>}=await owner.signed('create',{name:'Acceptance '+domain})
  const {realm}=book
  const fingerprint=digest(book.publicKey)
  assert.equal(book.state.cases.items.length,0)
  assert.equal(book.state.work.missions.length,0)
  assert.equal(book.state.governance.actors.length,1)
  const caseId=domain+'-001'
  async function invite(roles:string[]){
    const account=await register(roles.join(' '))
    const {token}=await owner.signed('invite',{realm,head:book.head,roles})
    book=(await account.signed('join',{token})).book
    return account
  }
  const reviewer=await invite(['reviewer','examiner','auditor'])
  const publisher=await invite(['publisher','officer'])
  const independent=await invite(['director','appeals'])
  const send:Send=async(actor,cmd)=>{
    const input={realm,id:randomUUID(),head:book.head,cmd}
    if('secret' in actor){
      const path='/api/machine/command'
      const receipt=await client(origin).post(path,signRequest(actor.secret,origin,path,input))
      book=(await owner.post('/api/org/read',{realm})).book
      assert.equal(receipt.head,book.head)
    }else book=(await actor.signed('command',input)).book
  }
  async function delegate(role:string,kind:string,controller:Wallet,actions=['case.act']){
    const secret=Buffer.from(p256.utils.randomPrivateKey()).toString('hex')
    const publicKey=Buffer.from(p256.getPublicKey(secret,true)).toString('hex')
    await send(owner,{type:'delegate.grant',name:'Acceptance '+role,publicKey,kind,roles:[role],controller:controller.id,provider:'local',
      expiresAt:new Date(Date.now()+3600000).toISOString(),scope:{missionIds:[],caseIds:[caseId],actions,maxCost:0}})
    return {secret}
  }
  const machines:Record<string,Worker>={}
  for(const action of definition.actions.filter((a:Fields)=>a.kind!=='person')){
    const controller=action.role==='runner'?publisher:action.role==='reviewer'||action.role==='controller'?independent:reviewer
    machines[action.id]=await delegate(action.role,action.kind,controller)
  }
  const delivery=await configureDelivery(domain,owner,reviewer,send,delegate,receiver,origin,realm)
  const draftId=domain+'-publication'
  await send(owner,{type:'design.draft',draftId,definition,process:domain})
  async function next(actor:Wallet,type:string,extra:Fields={}){
    const {revision,packet}=book.state.designer.drafts[0]
    await send(actor,{type:'design.'+type,draftId,revision,packet,...extra})
  }
  await next(owner,'simulate')
  const decision={decision:'accept',note:'Reviewed the complete action graph and evidence requirements.'}
  await assert.rejects(next(owner,'review',decision),/independent/i)
  await next(reviewer,'review',decision)
  await next(publisher,'approve')
  await next(publisher,'activate')
  await send(owner,{type:'case.open',process:domain,title:'Independent '+domain,caseId})
  const item=()=>book.state.cases.items[0]
  const act=(action:string,evidence:string,actor:Wallet|Worker=machines[action],extra:Fields={})=>send(actor,{type:'case.act',caseId,revision:item().revision,action,evidence,...extra})
  const deliver=async()=>{await delivery(item());book=(await owner.post("/api/org/read",{realm})).book;assert.equal(item().effects.at(-1)!.status,"confirmed")}
  if(domain==='release'){
    let previous:Buffer|undefined
    for(const version of ['a','b']){
      const entry=join(dir,'source-'+version+'.js')
      await writeFile(entry,'export function value(){return "'+version+'"}',{mode:0o600})
      const build=async()=>{
        const result=await Bun.build({entrypoints:[entry],format:'esm',target:'bun',minify:true})
        assert(result.success&&result.outputs.length===1)
        return Buffer.from(await result.outputs[0].arrayBuffer())
      }
      const bytes=await build()
      if(previous){
        const prior=previous
        assert.equal(bytes.length,prior.length)
        assert.equal(bytes.filter((b,i)=>b!==prior[i]).length,1)
      }
      previous=bytes
      const candidate='sha256:'+hash(bytes).toString('hex')
      const file=join(dir,'candidate-'+version+'.ts')
      await writeFile(file,bytes,{mode:0o600})
      const actual=execFileSync(process.execPath,['-e','import {value} from "./candidate-'+version+'.ts";console.log(value())'],
        {cwd:dir,encoding:'utf8',env:{PATH:process.env.PATH}})
      assert.equal(actual.trim(),version)
      assert.equal('sha256:'+hash(await readFile(file)).toString('hex'),candidate)
      assert.equal('sha256:'+hash(await build()).toString('hex'),candidate)
      await act('implement',candidate)
      if(version==='b'){
        assert.deepEqual(Object.keys(item().facts),['implement'])
        assert.equal(item().effects[0].status,'cancelled')
      }
      await act('test','Clean build '+candidate)
      await act('review','Inspected '+candidate)
      if(version==='b' && process.argv.includes('--race')){
        const {race}=await import('./decisive-race.ts')
        const result=await race(owner,book,{type:'case.act',caseId,revision:item().revision,action:'authorize',evidence:'Approved '+candidate})
        concurrency=result.race
        book=result.book
      }else await act('authorize','Approved '+candidate,owner)
    }
    await deliver()
  }else if(domain==='permit'){
    await act('submit','Original application',owner)
    await act('pay','Receipt 743')
    const payment=item().facts.pay.id
    await act('inspect','Initial inspection',reviewer)
    await act('decide','Denied for missing plan',publisher,{outcome:'deny'})
    await deliver()
    await send(owner,{type:'case.appeal',caseId,revision:item().revision,evidence:'Plan correction requested'})
    await send(independent,{type:'case.resolve',caseId,revision:item().revision,evidence:'Allow amendment',outcome:'reopen'})
    await act('submit','Revised application',owner)
    assert.equal(item().facts.pay.id,payment)
    assert.equal(item().facts.inspect,undefined)
    await act('inspect','Fresh inspection',reviewer)
    await act('decide','Complete',publisher)
    await deliver()
  }else{
    for(const cost of [100,105]){
      await act('quote','Offer USD '+cost,owner)
      assert.equal(item().facts.forecast,undefined)
      assert.equal(item().facts.reconcile,undefined)
      await act('forecast','Projected USD '+cost*2)
      await act('reconcile','Ledger USD '+cost)
    }
    await act('approve','Order capped at USD 105',independent)
    await deliver()
    await act('measure','Actual lifecycle cost USD 207',reviewer)
  }
  assert.equal(item().status,'completed')
  let budgetRace
  if(domain==='release'&&process.argv.includes('--reserve')){
    const {reserveRace}=await import('./decisive-race.ts')
    const {worker,pin,report}=await reserveRace({owner,controller:reviewer,send,read:()=>book,origin,client})
    book=(await owner.post('/api/org/read',{realm})).book
    await send(worker,{type:'work.renew',...pin,dispatch:true})
    await send(worker,{type:'work.submit',...pin,cost:50,body:'Zero repeat defects in the acceptance run',evidence:book.head})
    const {missions,quotas}=book.state.work
    assert(quotas)
    for(const entry of [missions[0],quotas[0]])assert.deepEqual([entry.reserved,entry.spent],[0,50])
    assert.equal(quotas[0].used,1)
    budgetRace={...report,spent:50,reserved:0}
  }
  const pins={witness,actors,fingerprint,head:book.head}
  const report=replay(book,fingerprint,book.head)
  assert.ok(report.valid,report.error)
  const verification=await verifyPasskeys(book,origin,pins)
  for(const [key,obj] of Object.entries({pins,book,verification,definition}))
    await writeFile(join(dir,domain+'-'+key+'.json'),JSON.stringify(obj,null,2),{mode:0o600})
  const native=JSON.parse(execFileSync(binary,['verify',join(dir,domain+'-book.json'),fingerprint,book.head,witness],
    {env:{PATH:process.env.PATH},encoding:'utf8'}))
  assert.equal(native.valid,true)
  assert.equal(native.replayed,true)
  assert.equal(native.witnessVerified,true)
  assert.equal(native.count,book.events.length)
  assert.equal(native.head,book.head)
  return {domain,origin,realm,native,budgetRace,concurrency,runtime:book.events[0].body.runtime,head:book.head,events:book.events.length,status:item().status,delivery:item().effects.map(e=>e.status)}
}

async function configureDelivery(domain:Domain,owner:Wallet,controller:Wallet,send:Send,delegate:Delegate,receiver:Receiver,origin:string,realm:string){
  for(const kind of {permit:['decision-notice','notify'],purchase:['send-order'],release:['deploy']}[domain]){
    await send(owner,{type:'dispatch.route',kind,url:receiver.endpoint,publicKey:receiver.key.publicKey})
  }
  const worker=await delegate('runner','system',controller,['dispatch.claim','dispatch.release','dispatch.receipt'])
  const keyFile=join(receiver.root,'workload.json')
  const settings=join(receiver.root,'dispatch.json')
  await writeFile(keyFile,JSON.stringify({privateKey:worker.secret}),{mode:0o600})
  await writeFile(settings,JSON.stringify({origin,realm,endpoint:receiver.endpoint,keyFile,...receiver.tls}),{mode:0o600})
  return async (item:{id:string,effects:{id:string}[]})=>{
    const op={caseId:item.id,effectId:item.effects.at(-1)!.id}
    const run=async()=>{
      const child=Bun.spawn([binary,'dispatch',settings,op.caseId,op.effectId],
        {env:{PATH:process.env.PATH},stdout:'pipe',stderr:'pipe'})
      const [status,data,error]=await Promise.all([child.exited,new Response(child.stdout).text(),new Response(child.stderr).text()])
      if(status!==0)throw Error(error||data)
      return JSON.parse(data)
    }
    if(domain==='purchase')await assert.rejects(run(),/No terminal receipt/i)
    const result=await run()
    assert.equal(result.outcome,'confirmed')
    assert.equal(receiver.count(result.operation),1)
    await assert.rejects(send(worker,{type:'dispatch.release',...op,fence:1}),/422|403|409/)
  }
}

// Disposable CA and separate client and provider leaves. The purchase path
// records the order but withholds the receipt until the subsequent lookup.
async function fixture(root:string){
  const file=(name:string)=>join(root,name)
  const openssl=(...args:string[])=>execFileSync('openssl',args,{cwd:root,stdio:'pipe'})
  await writeFile(file('req.cnf'),[
    '[req]','distinguished_name=dn','[dn]','[ca]','basicConstraints=critical,CA:true',
    'keyUsage=critical,keyCertSign,cRLSign','[server]','basicConstraints=CA:false',
    'subjectAltName=IP:127.0.0.1','extendedKeyUsage=serverAuth','[client]',
    'basicConstraints=CA:false','extendedKeyUsage=clientAuth'
  ].join('\n'))
  for(const role of ['ca','server','client']){
    const req=['req','-nodes','-config','req.cnf','-newkey','rsa:2048','-keyout',role+'.key','-subj','/CN='+role]
    if(role==='ca')openssl(...req,'-x509','-extensions','ca','-out','ca.pem','-days','1')
    else{
      openssl(...req,'-out',role+'.csr')
      openssl('x509','-req','-in',role+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
        '-days','1','-extfile','req.cnf','-extensions',role,'-out',role+'.pem')
    }
  }
  await chmod(file("client.key"),0o600)
  const key=keypair(),ledger=new Map<string,Fields>(),counts=new Map<string,number>()
  const server=Bun.serve({
    hostname:'127.0.0.1',port:0,tls:{cert:Bun.file(file('server.pem')),key:Bun.file(file('server.key')),
      ca:Bun.file(file('ca.pem')),requestCert:true,rejectUnauthorized:true},
    async fetch(req){
      const operation=req.headers.get('idempotency-key')
      assert.ok(operation)
      if(req.method==='POST'){
        counts.set(operation,(counts.get(operation)??0)+1)
        const body=await req.json() as Fields
        assert.equal(body.operation,operation)
        assert.ok(!ledger.has(operation),'Duplicate POST')
        const data={operation,digest:digest(body),outcome:'confirmed',reference:'Test receipt '+operation.slice(-12)}
        ledger.set(operation,{...data,signature:key.sign(data)})
        if(body.kind==='send-order')return new Response(null,{status:503})
      }else{
        assert.equal(req.method,'GET')
        assert.equal(new URL(req.url).searchParams.get('operation'),operation)
      }
      assert.ok(ledger.has(operation))
      return Response.json(ledger.get(operation))
    }
  })
  const endpoint='https://127.0.0.1:'+server.port+'/deliver'
  const tls={cert:file('client.pem'),key:file('client.key'),ca:file('ca.pem')}
  return {root,endpoint,key,tls,count:(id:string)=>counts.get(id),close:()=>server.stop(true)}
}

const directory=await mkdtemp(join(tmpdir(),'web5-acceptance-'))
console.log('Artifacts:',directory)
const reports=[]
for(const domain of domains){
  const selected=process.argv.slice(2).find(a=>!['--race','--reserve','--optimized'].includes(a))
  if(selected && domain!==selected)continue
  const root=await mkdtemp('/tmp/web5-d-')
  const close:{close:()=>void|Promise<void>}[]=[]
  try{
    const receiver=await fixture(root)
    close.push(receiver)
    const service=await launchLocal({binary,port:0,reuse:false,build:false,dataDir:join(root,'db'),env:{PATH:process.env.PATH}})
    close.push(service)
    const witness=JSON.parse(await readFile(join(root,'db-witness-ipc','s.client'),'utf8'))
    const report=await exercise(domain,directory,service.url,receiver,witness.pin)
    console.log(report)
    reports.push(report)
  }finally{
    for(const svc of close.reverse())await svc.close()
    await rm(root,{recursive:true,force:true})
  }
}
assert.ok(reports.length,'Choose release, permit or purchase')
await writeFile(join(directory,'results.json'),JSON.stringify(reports,null,2))
