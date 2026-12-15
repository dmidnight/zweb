import {test} from 'bun:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign, createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseExport, verifyExport } from './index.ts'

// Independent fixture encoder. All fixture object keys are nonnumeric.
const encode = (value:unknown) => JSON.stringify(value, (_,v) =>
  v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)) : v)
const hash = (value:unknown) => 'sha256:' + createHash('sha256').update(encode(value)).digest('hex')
const { privateKey,publicKey } = generateKeyPairSync('ec',{namedCurve:'P-256'})
const signature = (value:unknown) => sign('sha256',Buffer.from(encode(value)),{
  key:privateKey,dsaEncoding:'ieee-p1363'
}).toString('base64url')

function fixture(count=3) {
  const profile='web5-local/1', realm='demo'
  const events:{body:Record<string,unknown> & {command:{notes:string[],seq:number}},digest:string,signature:string,verified?:boolean}[]=[]
  let state!:{current:number|string,command:unknown}, head:string|null=null
  for(let seq=1;seq<=count;seq++) {
    const command={type:'write',notes:['signed','{quoted} "line"','支払い'],seq}
    state={current:seq,command}
    const body={
      realm,seq,id:'request-'+seq,time:'2026-12-14T18:23:40.000Z',
      actor:'maya',command,previous:head,stateDigest:hash(state)
    }
    head=hash(body)
    events.push({body,digest:head,signature:signature(body)})
  }
  return {realm,profile,events,head:head!,state,publicKey:publicKey.export({format:'jwk'}),
    seal:signature({profile,realm,head,count})}
}

test('offline verifier checks the local chain with separate signer and checkpoint pins',()=>{
  const data=fixture()
  const report=verifyExport(parseExport(JSON.stringify(data,null,2)))
  assert.equal(report.integrity,'verified')
  assert.equal(report.count,3)
  assert.match(report.signer,/untrusted/)
  const fingerprint=hash(data.publicKey)
  assert.equal(report.fingerprint,fingerprint)
  const pinned=verifyExport(data,{fingerprint,head:data.head})
  assert.match(pinned.signer,/matches/)
  assert.match(pinned.checkpoint,/matches/)
  assert.throws(()=>verifyExport(data,{fingerprint:hash({})}),/fingerprint/)
  // The earlier export was signed by the same authentic signer.
  const older=fixture(2)
  assert.doesNotThrow(()=>verifyExport(older,{fingerprint}))
  assert.throws(()=>verifyExport(older,{head:data.head}),/checkpoint/)
})

test('offline verifier rejects altered commands, missing events, fake signatures and extra claims',()=>{
  const data=fixture()
  for (const [patch,pattern] of [
    [d=>{d.events[1].body.command.seq=100},/digest/],
    [d=>{d.events[1].body.actor='ian';d.events[1].digest=hash(d.events[1].body)},/signature/],
    [d=>{d.events.splice(1,1)},/sequence/],
    [d=>{d.events[2].body.id=d.events[0].body.id},/duplicate/],
    [d=>{d.events[2].body.previous=null},/predecessor/],
    [d=>{d.events[1].body.realm='different'},/realm/],
    [d=>{d.seal=d.events[2].signature},/seal/],
    [d=>{d.events[0].signature+='='},/signature/],
    [d=>{d.state.current=99},/State/],
    [d=>{d.events[1].verified=true},/unsigned/],
    [d=>{d.events=[]},/history/],
    [d=>{d.publicKey.d='private'},/public P-256 key/],
    [d=>{d.state.current=2**54},/unsafe/],
    [d=>{d.state.current='\ud800'},/Unicode/]
  ] satisfies [(d:ReturnType<typeof fixture>)=>void,RegExp][]) {
    const copy=structuredClone(data)
    patch(copy)
    assert.throws(()=>verifyExport(copy),pattern)
  }
})

test('offline verifier detects malformed documents and duplicate escaped names',()=>{
  assert.throws(()=>parseExport('{"a":'), /Invalid JSON/)
  assert.throws(()=>parseExport('{"a":[{"id":1,"\\u0069d" : 2}]}'),/Duplicate/)
  assert.throws(()=>parseExport('['.repeat(130)+']'.repeat(130)),/Nesting/)
})

test('standalone verifier runs outside the checkout with only built-in libraries', ()=>{
  const dir=mkdtempSync(join(tmpdir(),'web5-verifier-'))
  try{
  const bin=fileURLToPath(new URL('index.ts',import.meta.url))
  const run=(...args:string[])=>spawnSync(process.execPath,[bin,...args],{cwd:dir,encoding:'utf8'})
  const data=fixture()
  writeFileSync(join(dir,'report.json'), JSON.stringify(data))
  const success=run('report.json',hash(data.publicKey),'--head',data.head)
  assert.equal(success.status,0,success.stderr)
  assert.equal(JSON.parse(success.stdout).count,3)
  assert.equal(run('report.json','--head',hash('wrong')).status,1)
  assert.equal(run('report.json','--head').status,3)
  assert.equal(run('missing.json').status,3)
  }finally{rmSync(dir,{recursive:true,force:true})}
})
