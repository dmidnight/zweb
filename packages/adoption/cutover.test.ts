import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {createCipheriv,pbkdf2Sync,createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {Database} from 'bun:sqlite'
import {create,execute} from '../kernel/live.ts'
import type {Command,Data} from '../types.ts'
import {hash as digest,keypair} from '../kernel/index.ts'
import {sample} from './index.ts'
import {sourceBody} from './live.ts'
import {receiverId} from './continuation.ts'

const origin='http://localhost:4180'
const hash=(bytes:string|Uint8Array)=>createHash('sha256').update(bytes).digest()

// This independent source uses an ES256 authenticator fixture. The receiver
// verifies actual signatures, exact input digests and external actor pins.
function wallet(name:string){
  const id=randomBytes(32).toString('base64url')
  const credentialId=randomBytes(32).toString('base64url')
  const keys=generateKeyPairSync('ec',{namedCurve:'P-256'})
  const {x,y}=keys.publicKey.export({format:'jwk'})
  assert(x && y)
  // Canonical COSE_Key map {1:2,3:-7,-1:1,-2:x,-3:y} for ES256.
  const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(x,'base64url'),
    Buffer.from('225820','hex'),Buffer.from(y,'base64url')])
  function approve(op:string,input:Data){
    const checksum=digest(['web5.command.v1','/api/org/'+op,input])
    const nonce=randomBytes(32).toString('base64url')
    const challenge=hash(JSON.stringify(['web5.approve.v1',id,checksum,nonce])).toString('base64url')
    const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge,origin}))
    const auth=Buffer.concat([hash('localhost'),Buffer.from([5,0,0,0,0])])
    const response={userHandle:id,clientDataJSON:client.toString('base64url'),authenticatorData:auth.toString('base64url'),
      signature:sign('sha256',Buffer.concat([auth,hash(client)]),keys.privateKey).toString('base64url')}
    return {type:'web5.approve.v1',userId:id,credentialId,nonce,origin,challenge,digest:checksum,rpID:'localhost',
      publicKey:cose.toString('base64url'),assertion:{type:'public-key',id:credentialId,rawId:credentialId,response,clientExtensionResults:{}}}
  }
  return {user:{id,name},fingerprint:'sha256:'+hash(cose).toString('hex'),approve}
}
type Wallet=ReturnType<typeof wallet>

test('A25 · signed import to offline independent receiving process with source storage closed',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'cutover-'))
  try{
    const store=new Database(join(dir,'source.db'))
    store.run('CREATE TABLE journal (seq INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)')
    const owner=wallet('Owner'),reviewer=wallet('Reconciler'),publisher=wallet('Publisher')
    const service=keypair(),name='Source organization'
    let book=create(service,{name,user:owner.user,proof:owner.approve('create',{name})})
    const realm=book.realm
    function persist(){
      store.run('INSERT INTO journal (snapshot) VALUES (?)',[JSON.stringify(book)])
      const row=store.query<{snapshot:string},[]>('SELECT snapshot FROM journal ORDER BY seq DESC LIMIT 1').get()
      assert(row)
      book=JSON.parse(row.snapshot)
    }
    persist()
    function append(actor:Wallet,cmd:Command,op='command',input?:Data){
      const id=crypto.randomUUID(),head=book.head
      const proof=actor.approve(op,input??{realm,head,id,cmd})
      book=execute(book,service,{user:actor.user,proof,id,head,cmd})
      persist()
    }
    async function invite(user:Wallet,roles:string[]){
      const tokenHash=digest(crypto.randomUUID())
      append(owner,{type:'member.invite',roles,tokenHash,expiresAt:new Date(Date.now()+60000).toISOString()},
        'invite',{realm,head:book.head,roles})
      append(user,{type:'member.join',roles,tokenHash},'join',{tokenHash})
    }
    async function send(actor:Wallet,type:string,fields:Data={}){
      append(actor,{type,...fields})
    }
    await invite(reviewer,['reviewer','reconciler'])
    await invite(publisher,['publisher'])
    const definition={profile:'process/1',object:'request',objective:'Review request',
      actions:[{id:'submit',role:'applicant',kind:'person',requires:[],independentOf:[],evidence:['statement']}]}
    const draftId='request-1'
    await send(owner,'design.draft',{draftId,definition,process:definition.object})
    for(const [user,op] of [[owner,'simulate'],[reviewer,'review'],[publisher,'approve'],[publisher,'activate']] as const){
      const {revision,packet}=book.state.designer.drafts[0]
      await send(user,'design.'+op,{draftId,revision,packet,...(op==='review'?{decision:'accept',note:'Reviewed scope and obligations.'}:{})})
    }
    const source=keypair(),sourcePin=digest(source.publicKey)
    const snapshot={...sample(new Date().toISOString()),process:'request'}
    await send(owner,'adopt.stage',{sourcePin,snapshot})
    const params=()=>{
      const b=book.state.adoption.batches[0]
      return {revision:b.revision,snapshotHash:b.snapshot,batchId:b.id,cutoff:b.cutoff}
    }
    const body=sourceBody(book.state.adoption.batches[0],realm)
    await send(reviewer,'adopt.stop',{...params(),sourcePin,reference:'Final source cutoff',
      receipt:{publicKey:source.publicKey,body,signature:source.sign(body)}})
    await send(publisher,'adopt.admit',{...params(),stopId:book.state.adoption.batches[0].stopped!.id})
    const custodian=keypair(),next=keypair(),destination=receiverId(custodian.publicKey)
    await send(owner,'adopt.exit',{destination})
    const {id:proposal,manifest}=book.state.adoption.exit!
    await send(reviewer,'adopt.seal',{proposal,destination,manifest})
    await assert.rejects(send(owner,'case.open',{caseId:'new-review',process:'request',title:'Rejected after seal'}),/fenced/)
    store.close()

    const password=randomBytes(32).toString('hex')
    const salt=randomBytes(16),iv=randomBytes(12),profile='handover-review/1'
    const aes=createCipheriv('aes-256-gcm',pbkdf2Sync(password,salt,600000,32,'sha256'),iv)
    aes.setAAD(Buffer.from(profile))
    const ciphertext=Buffer.concat([aes.update(JSON.stringify({book})),aes.final(),aes.getAuthTag()]).toString('base64')
    const archive={profile,iterations:600000,kdf:'PBKDF2-SHA-256',algorithm:'AES-256-GCM',iv:iv.toString('base64'),salt:salt.toString('base64'),ciphertext}
    const save=(path:string,data:unknown)=>{writeFileSync(join(dir,path),JSON.stringify(data),{mode:0o600});return join(dir,path)}
    const actors=Object.fromEntries([owner,reviewer,publisher].map(({user,fingerprint})=>[user.id,[fingerprint]]))
    const pins={actors,fingerprint:digest(book.publicKey),head:book.head}
    const mandate={type:'review.assign.v1',head:book.head,receiver:destination,source:snapshot.source,key:snapshot.rows[0].key,
      reviewer:next.publicKey,from:new Date().toISOString(),until:new Date(Date.now()+600000).toISOString()}
    const acceptance={type:'review.accept.v1',mandate:digest(mandate),at:new Date().toISOString()}
    const request={mandate:{body:mandate,publicKey:custodian.publicKey,signature:custodian.sign(mandate)},
      acceptance:{body:acceptance,signature:next.sign(acceptance)}}
    const args=[fileURLToPath(new URL('./receive.ts',import.meta.url)),save('archive',archive),origin,destination,save('pins',pins)]
    function receive(...extra:string[]){
      const result=spawnSync(process.execPath,[...args,...extra],{input:password,encoding:'utf8',cwd:dir})
      assert.equal(result.status,0,result.stderr)
      return JSON.parse(result.stdout)
    }
    const summary=receive()
    assert.equal(summary.pendingCents,8400)
    assert.equal(summary.duties[0].deadline,snapshot.rows[0].deadline)
    assert.equal(summary.duties[0].appeal,true)
    const file=save('request',request)
    const first=receive(file,dir)
    assert.equal(first.dispatch,false)
    assert.deepEqual(receive(file,dir),first)
  }finally{rmSync(dir,{recursive:true,force:true})}
},15000)
