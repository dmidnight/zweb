import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {isoCBOR} from '@simplewebauthn/server/helpers'
import {verifyPasskeys} from './passkey.ts'
import {fingerprint as hash} from './witness.ts'

const origin='http://localhost:4180', rpID='localhost'
const sha=(bytes:Uint8Array|string)=>createHash('sha256').update(bytes).digest()
const enc=(bytes:Uint8Array)=>Buffer.from(bytes).toString('base64url')
const random=()=>enc(randomBytes(32))

function authenticator(){
  const userId=random(),credentialId=random()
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
    return {type:'web5.approve.v1',origin,rpID,userId,digest,nonce,challenge,credentialId,assertion,publicKey:enc(cose)}
  }
  return {approve,user:{id:userId,name:'Test user'},pins:{[userId]:['sha256:'+sha(cose).toString('hex')]}}
}

test('passkey verifier checks user verification, origin, pinned key and exact request',async()=>{
  const a=authenticator(), path='/api/org/create',input={name:'Test organization'}
  const data={path,input,proof:a.approve(path,input)}
  const pinned=await verifyPasskeys(data,origin,{actors:a.pins})
  assert.equal(pinned.approval!.actorBinding,'pinned')
  assert.equal((await verifyPasskeys(data,origin)).approval!.actorBinding,'embedded key only')
  await assert.rejects(verifyPasskeys(data,'https://example.com'),/origin/)
  await assert.rejects(verifyPasskeys(data,origin,{actors:{}}),/bindings/)
  await assert.rejects(verifyPasskeys({...data,input:{name:'Other'}},origin),/digest/)
  await assert.rejects(verifyPasskeys({...data,proof:a.approve(path,input,1)},origin))
  data.proof.assertion.response.signature=random()
  await assert.rejects(verifyPasskeys(data,origin))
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
})

function keypair(){
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'})
  return {publicKey:publicKey.export({format:'jwk'}),sign:(data:unknown)=>enc(sign('sha256',canonical(data),{key:privateKey,dsaEncoding:'ieee-p1363'}))}
}
import {treeRoot,canonical} from './witness.ts'
import {p256} from '@noble/curves/p256'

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
  const {privateKey,publicKey}=generateKeyPairSync('ed25519')
  const body={type:'web5.witness.v1',realm,head:book.head,count:book.events.length,root:treeRoot(book),
    authority:hash(book.publicKey),signer:book.keyHistory.at(-1)!.kid}
  book.witness={body,publicKey:publicKey.export({format:'jwk'}),signature:enc(sign(null,canonical(body),privateKey))}
  const pins={witness:hash(book.witness.publicKey),actors:Object.assign({},...founders.map(f=>f.pins))}
  const result=await verifyPasskeys(book,origin,pins)
  assert.equal(result.approvals!.length,5)
  assert.equal(result.journal!.witness!.binding,'pinned')
  assert.equal(result.journal!.signingKeys.length,2)
  await assert.rejects(verifyPasskeys(book,origin,{...pins,witness:hash('wrong')}),/witness/)
  await assert.rejects(verifyPasskeys(journal(),origin,pins),/witness/)
  const copy=structuredClone(book)
  copy.keyHistory[1].transition!.signature=random()
  await assert.rejects(verifyPasskeys(copy,origin),/rotation/)
  consents.pop()
  await assert.rejects(verifyPasskeys(journal(),origin),/consent/)
})

test('machine command requires a passkey-approved grant, actor key and matching head',async()=>{
  const a=authenticator(),realm=random(),user=a.user.id
  const secret=p256.utils.randomPrivateKey()
  const publicKey=Buffer.from(p256.getPublicKey(secret,true)).toString('hex')
  const actor='machine:'+hash(publicKey).slice(7)
  const j=history(realm)
  j.append(user,'genesis',{type:'org.create',name:'Team'},a.approve('/api/org/create',{name:'Team'}))
  function admin(id:string,cmd:unknown){
    j.append(user,id,cmd,a.approve('/api/org/command',{realm,head:j.exportBook().head,id,cmd}))
  }
  function act(id:string){
    const cmd={type:'work.claim',missionId:'release',taskId:'test'}
    const expiresAt=new Date(Date.now()+60000).toISOString()
    const digest=hash(['web5.machine.v1',origin,'/api/machine/command',{realm,id,head:j.exportBook().head,cmd},expiresAt])
    const signature=p256.sign(Buffer.from(digest.slice(7),'hex'),secret,{lowS:true}).toCompactHex()
    j.append(actor,id,cmd,{type:'web5.machine.v1',userId:actor,digest,signature,publicKey,expiresAt,origin})
  }
  admin('bind',{type:'delegate.grant',publicKey,controller:user,expiresAt:new Date(Date.now()+3600000).toISOString(),
    scope:{actions:['work.claim'],missionIds:['release'],caseIds:[],maxCost:10}})
  act('one')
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
