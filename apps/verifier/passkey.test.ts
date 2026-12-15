import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {resolve} from 'node:path'
import {isoCBOR} from '@simplewebauthn/server/helpers'
import {verifyPasskeys} from './passkey.ts'
import {canonical,fingerprint as hash,treeRoot} from './witness.ts'
import {keypair} from '../../packages/kernel/index.ts'
import {pub,sign as signDevice} from '../../packages/pq/index.ts'

const origin='http://localhost:4180', rpID='localhost'
const sha=(bytes:Uint8Array|string)=>createHash('sha256').update(bytes).digest()
const enc=(bytes:Uint8Array)=>Buffer.from(bytes).toString('base64url')
const random=()=>enc(randomBytes(32))

function authenticator(){
  const userId=random(),credentialId=random()
  const seed=randomBytes(32),devicePublicKey=enc(pub(seed))
  function authorizeDevice(proof:{challenge:string,assertion:unknown},requestId=random()){
    const message=canonical(['zweb.device/1',origin,'approve',requestId,proof.challenge,proof.assertion,devicePublicKey])
    return {requestId,devicePublicKey,deviceSignature:enc(signDevice(seed,message))}
  }
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'})
  const {x,y}=publicKey.export({format:'jwk'})
  const cose=isoCBOR.encode(new Map<number,number|Buffer>([[1,2],[3,-7],[-1,1],[-2,Buffer.from(x!,'base64url')],[-3,Buffer.from(y!,'base64url')]]))
  function approve(path:string,input:unknown,flags=5){
    const digest=hash(['web5.command.v1',path,input])
    const nonce=random()
    const challenge=enc(sha(JSON.stringify(['web5.approve.v1',userId,digest,nonce])))
    const client=Buffer.from(JSON.stringify({origin,challenge,type:'webauthn.get'}))
    const auth=Buffer.concat([sha(rpID),Buffer.from([flags,0,0,0,0])])
    const signature=sign('sha256',Buffer.concat([auth,sha(client)]),privateKey)
    const assertion={id:credentialId,rawId:credentialId,type:'public-key',clientExtensionResults:{},response:{
      userHandle:userId,signature:enc(signature),clientDataJSON:enc(client),authenticatorData:enc(auth)}}
    return {type:'web5.approve.v1',origin,rpID,userId,digest,nonce,challenge,credentialId,assertion,publicKey:enc(cose),
      ...authorizeDevice({challenge,assertion})}
  }
  const binding=hash(['zweb.device-binding/1',enc(cose),devicePublicKey])
  return {approve,authorizeDevice,user:{id:userId,name:'Test user'},pins:{[userId]:[binding]}}
}

test('passkey verifier checks user verification, origin, pinned key and exact request',async()=>{
  const a=authenticator(), path='/api/org/create',input={name:'Test organization'}
  const data={path,input,proof:a.approve(path,input)}
  const pinned=await verifyPasskeys(data,origin,{actors:a.pins})
  assert.equal(pinned.approval!.actorBinding,'pinned')
  assert.equal((await verifyPasskeys(data,origin)).approval!.actorBinding,'embedded keys only')
  await assert.rejects(verifyPasskeys(data,'https://example.com'),/origin/)
  await assert.rejects(verifyPasskeys(data,origin,{actors:{}}),/bindings/)
  await assert.rejects(verifyPasskeys({...data,input:{name:'Other'}},origin),/digest/)
  await assert.rejects(verifyPasskeys({...data,proof:a.approve(path,input,1)},origin))
  data.proof.assertion.response.signature=random()
  Object.assign(data.proof,a.authorizeDevice(data.proof))
  await assert.rejects(verifyPasskeys(data,origin))
})

test('linked passkeys use exactly the handle derived from this wallet and device',async()=>{
  const a=authenticator(),path='/api/org/create',input={name:'Linked wallet'}
  const proof=a.approve(path,input)
  const check=(actor:string,key:string)=>{
    proof.assertion.response.userHandle=enc(sha(canonical(['zweb.link.handle/1',actor,key])))
    Object.assign(proof,a.authorizeDevice(proof))
    return verifyPasskeys({path,input,proof},origin,{actors:a.pins})
  }
  assert.equal((await check(a.user.id,proof.devicePublicKey)).approval!.actorBinding,'pinned')
  await assert.rejects(check(random(),proof.devicePublicKey),/Invalid user handle/)
  await assert.rejects(check(a.user.id,random()),/Invalid user handle/)
})

test('device signatures bind the complete passkey response and the enrolled key pair',async()=>{
  const a=authenticator(),path='/api/org/create',input={name:'Test organization'}
  const proof=a.approve(path,input)
  const check=(changes:object,actors?:unknown)=>verifyPasskeys({path,input,proof:{...proof,...changes}},origin,{actors})
  const report=await check({},a.pins)
  assert.equal(report.approval!.bindingFingerprint,a.pins[a.user.id][0])
  for(const field of ['devicePublicKey','deviceSignature','requestId']){
    await assert.rejects(check({[field]:undefined}))
    await assert.rejects(check({[field]:proof[field as keyof typeof proof]+'='}))
  }
  const wrongSignature=Buffer.from(proof.deviceSignature,'base64url')
  wrongSignature[0]^=1
  await assert.rejects(check({deviceSignature:enc(wrongSignature)}),/ML-DSA-65/)
  await assert.rejects(check({requestId:random()}),/ML-DSA-65/)
  await assert.rejects(check({assertion:{...proof.assertion,authenticatorAttachment:'platform'}}),/ML-DSA-65/)
  await assert.rejects(check({assertion:{...proof.assertion,clientExtensionResults:{extra:true}}}),/Unexpected assertion data/)
  const other=authenticator().authorizeDevice(proof)
  await assert.rejects(check(other,a.pins),/bindings/)
  await assert.rejects(check({},{[a.user.id]:[report.approval!.fingerprint]}),/bindings/)
})

test('the offline approval CLI loads its own ML-DSA verifier from another working directory',()=>{
  const a=authenticator(),path='/api/org/create',input={name:'Test organization'}
  const proof=a.approve(path,input)
  const cwd=mkdtempSync(resolve(tmpdir(),'zweb-approval-'))
  try{
    writeFileSync(resolve(cwd,'pins.json'),JSON.stringify({actors:a.pins}))
    const run=()=>{
      writeFileSync(resolve(cwd,'approval.json'),JSON.stringify({path,input,proof}))
      return Bun.spawnSync([process.execPath,resolve(import.meta.dir,'passkey.ts'),'approval.json',origin,'pins.json'],{cwd})
    }
    const result=run()
    assert.equal(result.exitCode,0,result.stderr.toString())
    assert.equal(JSON.parse(result.stdout.toString()).approval.actorBinding,'pinned')
    proof.deviceSignature=enc(randomBytes(3309))
    const rejected=run()
    assert.equal(rejected.exitCode,1)
    assert.match(rejected.stderr.toString(),/ML-DSA-65/)
  }finally{rmSync(cwd,{recursive:true,force:true})}
})

test('passkeys bind a service journal through membership changes',async()=>{
  const a=authenticator(),b=authenticator()
  const realm=random(),j=history(realm)
  const name='Test organization'
  const create=(signedName:string)=>a.approve('/api/org/create',{name:signedName})
  j.append(a.user.id,'genesis',{type:'org.create',name},create(name))
  const tokenHash=hash(random()),roles=['member']
  const expiresAt=new Date(Date.now()+120000).toISOString()
  j.append(a.user.id,'invite',{type:'member.invite',roles,tokenHash,expiresAt},
    a.approve('/api/org/invite',{realm,head:j.exportBook().head,roles}))
  j.append(b.user.id,'join',{type:'member.join',tokenHash,roles},b.approve('/api/org/join',{tokenHash}))
  j.append(a.user.id,'remove',{type:'member.remove',userId:b.user.id},
    a.approve('/api/org/remove',{realm,head:j.exportBook().head,userId:b.user.id}))
  const book=j.exportBook()
  const pins={actors:{...a.pins,...b.pins},head:book.head,fingerprint:hash(book.publicKey)}
  const report=await verifyPasskeys(book,origin,pins)
  assert.equal(report.approvals!.length,4)
  await assert.rejects(verifyPasskeys(book,origin,{actors:a.pins}),/Event 3/)
  const mismatch=history(realm)
  mismatch.append(a.user.id,'genesis',{type:'org.create',name},create('Different'))
  await assert.rejects(verifyPasskeys(mismatch.exportBook(),origin),/digest mismatch/)
  const unsignedHead=history(realm)
  unsignedHead.append(a.user.id,'genesis',{type:'org.create',name},create(name))
  unsignedHead.append(a.user.id,'invite',{type:'member.invite',roles,tokenHash,expiresAt},
    a.approve('/api/org/invite',{realm,roles}))
  await assert.rejects(verifyPasskeys(unsignedHead.exportBook(),origin),/digest mismatch/)
})

function history(realm:string){
  const state={live:true}
  let service=keypair(),head:string|null=null
  const {publicKey}=service
  const events:{body:unknown,signature:string,digest:string}[]=[]
  const keyHistory:{kid:string,publicKey:JsonWebKey,transition?:{body:unknown,signature:string}}[]=[{kid:hash(publicKey),publicKey}]
  function rotate(){
    const next=keypair()
    const body={type:'web5.rotate.v1',purpose:'journal',previousKid:hash(service.publicKey),kid:hash(next.publicKey),publicKey:next.publicKey}
    keyHistory.push({kid:body.kid,publicKey:body.publicKey,transition:{body,signature:service.sign(body)}})
    service=next
  }
  function append(actor:string,id:string,command:unknown,proof:unknown){
    const body={actor,realm,id,command,proof,previous:head,signingKid:hash(service.publicKey),time:new Date().toISOString(),
      stateDigest:hash(state),seq:events.length+1}
    head=hash(body)
    events.push({body,signature:service.sign(body),digest:head})
  }
  function exportBook(){
    const profile='web5-local/1'
    return {profile,realm,publicKey,events,head,state,keyHistory,witness:undefined as {body:unknown,publicKey:JsonWebKey,signature:string}|undefined,seal:service.sign({profile,realm,head,count:events.length})}
  }
  return {append,rotate,exportBook}
}

test('joint consent, rotated service key and pinned external witness are independently checked',async()=>{
  const founders=[authenticator(),authenticator(),authenticator()]
  const realm=random(),name='Joint test'
  const packet={id:realm,name,origin,creator:founders[0].user.id,expiresAt:new Date(Date.now()+100000).toISOString(),
    participants:founders.map((a,i)=>({...a.user,seat:i===2?'publisher':'board'}))}
  const digest=hash(packet),input={id:realm,digest}
  const consents=founders.map(a=>({actor:a.user.id,at:new Date().toISOString(),proof:a.approve('/api/founding/consent',input)}))
  function journal(){
    const j=history(realm)
    const founder=founders[0]
    j.append(founder.user.id,'genesis',{type:'org.create',name,formation:{packet,digest,consents}},
      founder.approve('/api/founding/activate',input))
    const head=j.exportBook().head
    j.rotate()
    const cmd={type:'work.pause',mission:'test'}
    j.append(founder.user.id,'action',cmd,founder.approve('/api/org/command',{realm,id:'action',head,cmd}))
    return j.exportBook()
  }
  const book=journal()
  const witness=keypair()
  const body={type:'web5.witness.v1',realm,head:book.head,count:book.events.length,root:treeRoot(book),
    authority:hash(book.publicKey),signer:book.keyHistory.at(-1)!.kid}
  book.witness={body,publicKey:witness.publicKey,signature:witness.sign(body)}
  const pins={witness:hash(book.witness.publicKey),actors:Object.assign({},...founders.map(f=>f.pins))}
  const result=await verifyPasskeys(book,origin,pins)
  assert.equal(result.approvals!.length,5)
  assert.equal(result.journal!.witness!.binding,'pinned')
  assert.equal(result.journal!.signingKeys.length,2)
  await assert.rejects(verifyPasskeys(book,origin,{...pins,witness:hash('wrong')}),/witness/)
  await assert.rejects(verifyPasskeys(journal(),origin,pins),/witness/)
  const invalidWitness={...book,witness:{...book.witness,signature:enc(randomBytes(64))}}
  await assert.rejects(verifyPasskeys(invalidWitness,origin,pins),/witness signature/)
  const extended={...book,witness:{...book.witness,verified:true}}
  await assert.rejects(verifyPasskeys(extended,origin,pins),/witness envelope/)
  const copy=structuredClone(book)
  copy.keyHistory[1].transition!.signature=random()
  await assert.rejects(verifyPasskeys(copy,origin),/rotation/)
  const unsigned=structuredClone(book)
  Object.assign(unsigned.keyHistory[1].transition!,{verified:true})
  await assert.rejects(verifyPasskeys(unsigned,origin),/rotation envelope/)
  Object.assign(unsigned.keyHistory[0],{verified:true})
  await assert.rejects(verifyPasskeys(unsigned,origin),/key history/)
  consents.pop()
  await assert.rejects(verifyPasskeys(journal(),origin),/consent/)
})

for(const forged of [false,true])test(forged?'machine signature from a substituted key is rejected':'machine command requires a live grant and matching ML-DSA key',async()=>{
  const a=authenticator(),realm=random(),user=a.user.id
  const machine=keypair()
  const publicKey=machine.publicKey.pub
  const actor='machine:'+hash(publicKey).slice(7)
  const j=history(realm)
  j.append(user,'genesis',{type:'org.create',name:'Team'},a.approve('/api/org/create',{name:'Team'}))
  function admin(id:string,cmd:unknown){
    j.append(user,id,cmd,a.approve('/api/org/command',{realm,head:j.exportBook().head,id,cmd}))
  }
  function act(id:string){
    const cmd={type:'work.claim',missionId:'release',taskId:'test'}
    const expiresAt=new Date(Date.now()+60000).toISOString()
    const message=['zweb.machine/1',origin,'/api/machine/command',{realm,id,head:j.exportBook().head,cmd},expiresAt]
    const digest=hash(message)
    const signature=(forged?keypair():machine).sign(message)
    j.append(actor,id,cmd,{type:'zweb.machine/1',userId:actor,digest,signature,publicKey,expiresAt,origin})
  }
  admin('bind',{type:'delegate.grant',publicKey,controller:user,expiresAt:new Date(Date.now()+3600000).toISOString(),
    scope:{actions:['work.claim'],missionIds:['release'],caseIds:[],maxCost:10}})
  act('one')
  if(forged){
    await assert.rejects(verifyPasskeys(j.exportBook(),origin,{actors:a.pins}),/ML-DSA-65 machine signature/)
    return
  }
  const report=await verifyPasskeys(j.exportBook(),origin,{actors:a.pins})
  const last=report.approvals!.at(-1)
  assert(last && 'grantEvent' in last)
  assert.equal(last.grantEvent,2)
  admin('remove',{type:'delegate.revoke',grantId:actor})
  act('two')
  await assert.rejects(verifyPasskeys(j.exportBook(),origin),/Inactive machine/)
})

test('joint wallet journal retains historical signer binding after founder succession',async()=>{
  const wallets=Array.from({length:5},authenticator)
  const realm=random(),name='Joint authority',j=history(realm)
  const packet={name,id:realm,origin,expiresAt:new Date(Date.now()+120000).toISOString(),
    participants:wallets.slice(0,4).map((w,i)=>({...w.user,seat:i===2?'publisher':'board'}))}
  const digest=hash(packet),input={id:realm,digest}
  const consents=wallets.slice(0,4).map(w=>({actor:w.user.id,at:new Date().toISOString(),
    proof:w.approve('/api/founding/consent',input)}))
  j.append(wallets[3].user.id,'genesis',{type:'org.create',name,formation:{packet,digest,consents}},
    wallets[3].approve('/api/founding/activate',input))
  const book=j.exportBook
  const roles=['member'],tokenHash=hash(random())
  const from=wallets[0].user.id,to=wallets[4].user.id
  j.append(wallets[1].user.id,'invite',{type:'member.invite',tokenHash,roles,expiresAt:packet.expiresAt},
    wallets[1].approve('/api/org/invite',{realm,head:book().head,roles}))
  j.append(to,'join',{type:'member.join',roles,tokenHash},wallets[4].approve('/api/org/join',{tokenHash}))
  function act(i:number,cmd:unknown){
    const id=random(),w=wallets[i]
    j.append(w.user.id,id,cmd,w.approve('/api/org/command',{realm,id,head:book().head,cmd}))
  }
  const proposal={type:'gov.propose',id:'move',kind:'transfer',role:'board',from,to,title:'Replace organizer'}
  act(1,proposal)
  const motion={id:'move',digest:hash(proposal)}
  for(const i of [1,3])act(i,{type:'gov.vote',...motion,choice:'yes'})
  act(4,{type:'gov.accept',...motion})
  act(2,{type:'gov.activate',...motion})
  j.append(to,'remove',{type:'member.remove',userId:from},
    wallets[4].approve('/api/org/remove',{realm,head:book().head,userId:from}))
  const actors=Object.assign({},...wallets.map(w=>w.pins))
  const result=await verifyPasskeys(book(),origin,{actors})
  assert.equal(result.approvals!.at(-1)!.actor,to)
  delete actors[from]
  await assert.rejects(verifyPasskeys(book(),origin,{actors}),/Event 1/)
})
