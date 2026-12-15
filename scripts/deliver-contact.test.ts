import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtempSync,writeFileSync,rmSync,symlinkSync,chmodSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {deliver,privateConfig} from './deliver-contact.ts'

const now=Date.parse('2026-12-14T00:00:00.000Z')
const job={version:1,channel:'EmailReceipt',id:'33457881-520c-4924-8ed2-71835063f334',address:'test@example.org',
  code:'00112233',expiresAt:new Date(now+600000).toISOString()}
const twilio={account:'AC'+'a'.repeat(32),key:'SK'+'a'.repeat(32),secret:'s'.repeat(32),prefixes:['+1'],from:'+14155550100'}
const config={
  EmailReceipt:{from:'mail@example.org',key:'re_'+'x'.repeat(32)},
  SmsReceipt:twilio,
  WhatsAppReceipt:{...twilio,template:'HX'+'a'.repeat(32)},
  PostalReceipt:{from:'adr_abc',key:'live_'+'x'.repeat(32),template:'tmpl_123'}
}

test('contact adapter permits only an owner-private local config',()=>{
  const dir=mkdtempSync(join(tmpdir(),'contact-test-'))
  try{
    const file=join(dir,'keys.json')
    writeFileSync(file,JSON.stringify(config),{mode:0o600})
    assert.deepEqual(privateConfig(file),config)
    symlinkSync(file,file+'.link')
    assert.throws(()=>privateConfig(file+'.link'))
    chmodSync(file,0o644)
    assert.throws(()=>privateConfig(file))
  }finally{rmSync(dir,{recursive:true,force:true})}
})

test('contact sends exact provider requests through an injected transport',async()=>{
  for(const [channel,address] of [
    ['EmailReceipt',job.address],['SmsReceipt','+14155550199'],['WhatsAppReceipt','+14155550199'],
    ['PostalReceipt','1 Main St Apt 3, Tampa, FL, 33602, US']
  ]){
    let calls=0
    await deliver({...job,channel,address},config,async(url,init)=>{
      calls++
      assert.equal(init.method,'POST')
      assert.equal(init.redirect,'error')
      assert.ok(init.signal)
      assert.ok(!url.includes(job.code) && !url.includes(address))
      const headers=new Headers(init.headers)
      assert.ok(headers.has('Authorization'))
      const body=String(init.body)
      if(channel==='EmailReceipt'){
        assert.equal(url,'https://api.resend.com/emails')
        assert.equal(headers.get('Idempotency-Key'),job.id)
        assert.deepEqual(JSON.parse(body).to,[address])
        assert.ok(JSON.parse(body).text.includes(job.code))
        return Response.json({id:job.id})
      }
      if(channel==='PostalReceipt'){
        assert.equal(url,'https://api.lob.com/v1/letters')
        assert.equal(headers.get('Idempotency-Key'),job.id)
        assert.equal(JSON.parse(body).to.address_line1,'1 Main St Apt 3')
        assert.equal(JSON.parse(body).merge_variables.code,job.code)
        return Response.json({id:'ltr_abc'})
      }
      assert.equal(url,'https://api.twilio.com/2010-04-01/Accounts/'+twilio.account+'/Messages.json')
      const form=new URLSearchParams(body)
      if(channel==='WhatsAppReceipt'){
        assert.equal(form.get('To'),'whatsapp:'+address)
        assert.equal(form.get('ContentSid'),config.WhatsAppReceipt.template)
        assert.deepEqual(JSON.parse(form.get('ContentVariables')!),{'1':job.code})
      }else{
        assert.equal(form.get('To'),address)
        assert.ok(form.get('Body')?.includes(job.code))
      }
      return Response.json({sid:'SM'+'a'.repeat(32),status:'queued'})
    },now)
    assert.equal(calls,1)
  }
})

test('contact rejects extra fields, expired or invalid destinations and unconfigured channels before I/O',async()=>{
  let calls=0
  const send=async()=>{calls++;return Response.json({id:job.id})}
  for(const extra of [
    {url:'https://other.invalid'},{code:'1234'},{expiresAt:new Date(now).toISOString()},
    {channel:'WhatsAppReceipt',address:'+447700900100'},{channel:'PostalReceipt',address:'unstructured'},
    {address:'mail@example.org\r\nBCC: other@example.org'}
  ])await assert.rejects(deliver({...job,...extra},config,send,now))
  await assert.rejects(deliver(job,{},send,now))
  assert.equal(calls,0)
})

test('contact never retries an ambiguous provider outcome',async()=>{
  for(const response of [new Response(null,{status:429}),Response.json({}),Response.json({id:null})]){
    let calls=0
    await assert.rejects(deliver(job,config,async()=>{calls++;return response},now))
    assert.equal(calls,1)
  }
})
