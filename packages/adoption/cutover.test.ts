import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {chmodSync,linkSync,mkdtempSync,rmSync,statSync,symlinkSync,unlinkSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {Database} from 'bun:sqlite'
import {create,execute} from '../kernel/live.ts'
import type {Command,Data} from '../types.ts'
import {hash as digest,keypair} from '../kernel/index.ts'
import {origin,wallet} from '../../scripts/fixture-wallet.ts'
import {sample} from './index.ts'
import {sourceBody} from './live.ts'
import {receiverId} from './continuation.ts'
import {fingerprint,seal} from './archive.ts'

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

    const receiver=fileURLToPath(new URL('./receive.ts',import.meta.url))
    function cli(...args:string[]){
      return spawnSync(process.execPath,[receiver,...args],{encoding:'utf8',cwd:dir})
    }
    function success(...args:string[]){
      const result=cli(...args)
      assert.equal(result.status,0,result.stderr)
      return JSON.parse(result.stdout)
    }
    function reject(...args:string[]){
      const result=cli(...args)
      assert.equal(result.status,1)
      assert.equal(result.stdout,'')
    }
    const keyFile=join(dir,'recipient.seed')
    const packet=success('keygen',destination,keyFile)
    assert.deepEqual(Object.keys(packet).sort(),['fingerprint','recipient'])
    assert.equal(await fingerprint(packet.recipient),packet.fingerprint)
    assert.equal(statSync(keyFile).mode&0o777,0o600)
    assert.equal(statSync(keyFile).size,64)
    reject('keygen',destination,keyFile)
    const archive=await seal({book},packet.recipient,'exit',destination)
    const save=(path:string,data:unknown)=>{writeFileSync(join(dir,path),JSON.stringify(data),{mode:0o600});return join(dir,path)}
    const actors=Object.fromEntries([owner,reviewer,publisher].map(({user,fingerprint})=>[user.id,[fingerprint]]))
    const pins={actors,fingerprint:digest(book.publicKey),head:book.head}
    const mandate={type:'review.assign.v1',head:book.head,receiver:destination,source:snapshot.source,key:snapshot.rows[0].key,
      reviewer:next.publicKey,from:new Date().toISOString(),until:new Date(Date.now()+600000).toISOString()}
    const acceptance={type:'review.accept.v1',mandate:digest(mandate),at:new Date().toISOString()}
    const request={mandate:{body:mandate,publicKey:custodian.publicKey,signature:custodian.sign(mandate)},
      acceptance:{body:acceptance,signature:next.sign(acceptance)}}
    const path=save('archive',archive)
    const args=[path,origin,destination,save('pins',pins)]
    reject(...args)
    const other=join(dir,'other.seed')
    success('keygen',destination,other)
    reject(...args,other)
    reject(path,origin,'different-destination',args[3],keyFile)
    reject(path,origin,destination,save('wrong-pins',{...pins,head:digest('untrusted')}),keyFile)
    chmodSync(keyFile,0o644)
    reject(...args,keyFile)
    chmodSync(keyFile,0o600)
    symlinkSync(keyFile,keyFile+'.link')
    reject(...args,keyFile+'.link')
    linkSync(keyFile,keyFile+'.copy')
    reject(...args,keyFile)
    unlinkSync(keyFile+'.copy')
    writeFileSync(other,new Uint8Array(63))
    reject(...args,other)
    const summary=success(...args,keyFile)
    assert.equal(summary.pendingCents,8400)
    assert.equal(summary.duties[0].deadline,snapshot.rows[0].deadline)
    assert.equal(summary.duties[0].appeal,true)
    const file=save('request',request)
    const first=success(...args,keyFile,file,dir)
    assert.equal(first.dispatch,false)
    assert.deepEqual(success(...args,keyFile,file,dir),first)
  }finally{rmSync(dir,{recursive:true,force:true})}
},15000)
