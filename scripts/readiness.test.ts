import {test,expect} from 'bun:test'
import {generateKeyPairSync,sign} from 'node:crypto'
import {assess,verifyReview} from './readiness.ts'
import {mandatory,sha,gateChecks} from './qualification.ts'

const source = {digest:sha('source'),commit:'c'.repeat(40),dirty:false}
const report = {passed:true,release:true,source,checks:mandatory.map(name=>({name,exit:0,durationMs:1,logDigest:sha(name)}))}
test('qualification is complete, unique, ordered and source-specific',()=>{
  expect(assess(source,report).state).toBe('passed')
  expect(assess({...source,digest:sha('new')},report).state).toBe('stale')
  expect(assess({...source,dirty:true},report).state).toBe('dirty')
  expect(assess(source,{...report,release:false}).state).toBe('development')
  expect(assess(source,{...report,checks:report.checks.slice(0,-1)}).state).toBe('incomplete')
  expect(assess(source,{...report,checks:[...report.checks,...report.checks]}).state).toBe('invalid')
  expect(assess(source,{...report,checks:[{...report.checks[0],exit:1}]}).state).toBe('failed')
  expect(new Set(mandatory).size).toBe(mandatory.length)
  for(let i=1;i<=32;i++) expect(gateChecks['A'+String(i).padStart(2,'0')].length).toBeGreaterThan(0)
})
test('review evidence binds gate, release, image, report, separate signer and deadline',()=>{
  const pair = () => generateKeyPairSync('ed25519',{publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}})
  const author=pair(), reviewer=pair()
  const binding={commit:source.commit,manifest:sha('manifest'),image:'sha256:'+sha('image'),report:sha('report')}
  const evidence=Buffer.from('field report')
  const bytes=Buffer.from(JSON.stringify({...binding,profile:'zweb.review/1',gate:'A09',issued:100,expires:200,decision:'approved',evidence:sha(evidence)}))
  const signature=sign(null,bytes,reviewer.privateKey)
  const check=(now=150,release=author.publicKey,gate='A09',b=binding,e=evidence)=>verifyReview(gate,b,release,reviewer.publicKey,bytes,signature,e,now)
  expect(check()).toBe(true)
  expect(check(200)).toBe(false)
  expect(check(99)).toBe(false)
  expect(check(150,reviewer.publicKey)).toBe(false)
  expect(check(150,author.publicKey,'A08')).toBe(false)
  for (const key of Object.keys(binding)) expect(check(150,author.publicKey,'A09',{...binding,[key]:'changed'})).toBe(false)
  expect(check(150,author.publicKey,'A09',binding,Buffer.from('tampered'))).toBe(false)
  signature[0]^=1
  expect(check()).toBe(false)
})

test('settlement review also needs a recent matching runtime and canonical readbacks',()=>{
  const keys = () => generateKeyPairSync('ed25519',{publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}})
  const publisher=keys(), reviewer=keys()
  const binding={commit:source.commit,manifest:sha('manifest'),image:'sha256:'+sha('image'),report:sha('report')}
  const now=1800000000
  const runtime=require('node:fs').readFileSync(import.meta.dir+'/../backend/runtime.digest','utf8').trim()
  const check=(change:Record<string,unknown>)=>{
    const evidence=Buffer.from(JSON.stringify({profile:'zweb.settlement-recheck/1',network:'zcash:mainnet',runtime,ok:true,
      batchSha256:sha('batch'),checkedAt:new Date(now*1000).toISOString(),receipts:4,passes:2,matchingRetries:4,consecutiveLeasePeriods:2,...change}))
    const statement=Buffer.from(JSON.stringify({...binding,profile:'zweb.review/1',gate:'settlement',issued:now,expires:now+60,decision:'approved',evidence:sha(evidence)}))
    return verifyReview('settlement',binding,publisher.publicKey,reviewer.publicKey,statement,sign(null,statement,reviewer.privateKey),evidence,now)
  }
  expect(check({})).toBe(true)
  expect(check({runtime:'different'})).toBe(false)
  expect(check({batchSha256:undefined})).toBe(false)
  expect(check({receipts:3})).toBe(false)
  expect(check({batchSha256:sha('batch'),checkedAt:new Date((now-86401)*1000).toISOString()})).toBe(false)
})

import {compareAssets,waitForHealth} from './deployment.ts'
test('deployed asset comparison checks exact names and bytes',()=>{
  const entries=['aaa  a','bbb  b']
  compareAssets('bbb  b\naaa  a',entries)
  for(const invalid of ['aaa  a','aaa  a\naaa  a','aaa  a\nbbb  c','aaa  a\nbbb  b\nccc  c'])
    expect(()=>compareAssets(invalid,entries)).toThrow()
})

test('operations accepts signed recovery evidence bound to the qualified build',()=>{
  const keys=()=>generateKeyPairSync('ed25519',{publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}})
  const release=keys(), reviewer=keys()
  const binding={commit:source.commit,manifest:sha('manifest'),image:'sha256:'+sha('image'),report:sha('report')}
  const proof=Buffer.from('Fenced writer. Restored snapshot and verified signed receipts against the retained head.')
  const bytes=Buffer.from(JSON.stringify({...binding,profile:'zweb.review/1',gate:'operations',issued:100,expires:200,decision:'approved',evidence:sha(proof)}))
  const signature=sign(null,bytes,reviewer.privateKey)
  const valid=(evidence:Buffer)=>verifyReview('operations',binding,release.publicKey,reviewer.publicKey,bytes,signature,evidence,150)
  expect(valid(proof)).toBe(true)
  expect(valid(Buffer.from('different report'))).toBe(false)
})

test('deployment waits only for a healthy restart of the same read-only image',()=>{
  const states=['id starting true','id starting true','id healthy true']
  let waits=0
  waitForHealth(()=>states.shift()!,'id','web',()=>{waits++})
  expect(waits).toBe(2)
  for(const bad of ['other starting true','id unhealthy true','id starting false','other healthy true']){
    expect(()=>waitForHealth(()=>bad,'id','web',()=>{waits++})).toThrow()
  }
  expect(waits).toBe(2)
  expect(()=>waitForHealth(()=>'id starting true','id','web',()=>{})).toThrow('did not become healthy')
})
