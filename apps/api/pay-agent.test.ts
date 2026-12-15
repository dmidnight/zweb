import {afterEach,test} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtemp,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {payOrder,externalWallet,type PaymentIntent,type PaymentRequest} from './pay-agent.ts'

const payTo='u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0'
const config={network:'zcash:mainnet',asset:'ZEC',amount:'53000',confirmations:10}
const origin='https://issuer.invalid',orderId='test-order'
const url=origin+'/api/dcx/pay/'+orderId
const required={x402Version:2,resource:{url},accepts:[{scheme:'exact-zec',network:config.network,
  amount:config.amount,asset:config.asset,payTo,maxTimeoutSeconds:900,
  extra:{minHeight:3000000,confirmations:10,dcxNonce:'c'.repeat(64)}}]}
const transaction='3'.repeat(64)
const grant={origin,orderId,agentToken:'a'.repeat(43),
  network:config.network,payTo,maxAmount:'53000',maxFee:'15000',expiresAt:new Date(Date.now()+890000).toISOString(),
  ...required.accepts[0]!.extra}
const encode=(v:unknown)=>Buffer.from(JSON.stringify(v)).toString('base64')
const offer=(quote=required)=>Response.json(quote,{status:402,headers:{'PAYMENT-REQUIRED':encode(quote)}})
const receipt={network:config.network,amount:config.amount,transaction,confirmations:10,success:true,
  height:3000001,blockHash:'b'.repeat(64)}
async function state(){
  const directory=await mkdtemp(join(tmpdir(),'web5-payment-'))
  dirs.push(directory)
  // Cleanup is deferred until the CLI and all requests finish.
  return directory
}
const dirs:string[]=[]
afterEach(async()=>{
  for(const directory of dirs.splice(0))await rm(directory,{recursive:true,force:true})
})
const request:PaymentRequest=(endpoint,opts)=>{
  assert.equal(endpoint,url)
  assert.equal(opts.headers.Authorization,'Bearer '+grant.agentToken)
  assert.equal(opts.redirect,'error')
  const header=opts.headers['PAYMENT-SIGNATURE']
  if(!header)return offer()
  const payment=JSON.parse(Buffer.from(header,'base64').toString('utf8'))
  assert.deepEqual(payment,{x402Version:2,resource:required.resource,accepted:required.accepts[0],payload:{transaction}})
  return Response.json({order:{status:'issued',id:orderId,receipt}},{headers:{'PAYMENT-RESPONSE':encode(receipt)}})
}

test('ZEC agent restricts wallet inputs and resubmits evidence without a second transfer',async()=>{
  const directory=await state()
  let sends=0
  const wallet=async(intent:PaymentIntent)=>{
    sends++
    assert.equal(intent.dcxNonce,grant.dcxNonce)
    assert.equal(intent.amount,config.amount)
    assert.equal(intent.maxFee,grant.maxFee)
    assert.equal(intent.payTo,payTo)
    assert.equal(intent.orchardOnly,true)
    assert.equal(intent.pool,'ironwood')
    assert.ok(!JSON.stringify(intent).includes(grant.agentToken))
    return {orchardOnly:true,pool:'ironwood',transaction,fee:'10000'}
  }
  const disconnect:PaymentRequest=(url,opts)=>{
    if(opts.headers['PAYMENT-SIGNATURE'])throw Error('lost response')
    return request(url,opts)
  }
  await assert.rejects(payOrder(grant,{wallet,request:disconnect,directory}),/uncertain/)
  assert.deepEqual((await payOrder(grant,{wallet,request,directory})).receipt,receipt)
  assert.equal(sends,1)
  await assert.rejects(payOrder(grant,{transaction:'2'.repeat(64),request,directory}),/uncertain/)
})

test('ZEC agent rejects changed orders and missing fee approval before invoking a wallet',async()=>{
  const directory=await state()
  let sends=0
  const options={directory,request,wallet:()=>{sends++}}
  for(const change of [{network:'eip155:8453'},{maxAmount:'52999'},{expiresAt:new Date().toISOString()},
    {origin:'http://issuer.invalid'},{orderId:'other-order'},{payTo:payTo.slice(0,-1)+'1'},
    {dcxNonce:'ab'.repeat(32)},{payTo:'t1HxutHFt2Sejz7fs92wFVAbsFM7NDjsBG6'},{maxFee:''},{maxFee:1},{confirmations:11},{minHeight:2999999}]){
    await assert.rejects(payOrder({...grant,...change},options))
  }
  for(const change of [{asset:'ETH'},{amount:'1.2'},{scheme:'exact'},{maxTimeoutSeconds:42}]){
    const quote=structuredClone(required)
    Object.assign(quote.accepts[0]!,change)
    await assert.rejects(payOrder(grant,{...options,request:()=>offer(quote)}))
  }
  assert.equal(sends,0)
})

test('concurrent wallet execution, crash and restart preserve a single spend attempt',async()=>{
  const directory=await state()
  let sends=0
  const wallet=async()=>{sends++;throw Error('wallet timeout')}
  const run=()=>payOrder(grant,{wallet,request,directory})
  await Promise.all([assert.rejects(run()),assert.rejects(run())])
  await assert.rejects(run())
  assert.equal(sends,1)
  const prior=()=>Response.json({order:{id:orderId,status:'pending'}},{status:202})
  const pending:PaymentRequest=(_,opts)=>opts.headers['PAYMENT-SIGNATURE']?prior():offer()
  assert.deepEqual(await payOrder({...grant,maxFee:''},{request:pending,directory,transaction}),
    {status:'pending',orderId,transaction})
  assert.deepEqual(await payOrder(grant,{request:prior,directory,wallet}),{status:'pending',orderId})
  assert.equal((await run()).status,'issued')
  assert.equal(sends,1)
})

test('external adapter handles one JSON payload and rejects excessive reported fees',async()=>{
  const directory=await state()
  const file=join(directory,'wallet.ts')
  await writeFile(file,'#!'+process.execPath+'\nprocess.stdin.on("data",d=>{const intent=JSON.parse(d);if(!intent.orchardOnly||intent.amount!=="53000")process.exit(1);console.log(JSON.stringify({orchardOnly:true,pool:"ironwood",transaction:"3".repeat(64),fee:"20000"}))})',{mode:0o700})
  const wallet=externalWallet(file)
  assert.deepEqual(await wallet({orchardOnly:true,pool:'ironwood',amount:'53000',network:'zcash:mainnet',idempotencyKey:orderId,payTo,maxFee:grant.maxFee,expiresAt:grant.expiresAt,dcxNonce:grant.dcxNonce,minHeight:grant.minHeight,confirmations:grant.confirmations}),{orchardOnly:true,pool:'ironwood',transaction,fee:'20000'})
  await assert.rejects(payOrder(grant,{wallet,request,directory}),/uncertain/)
})

test('wallet must confirm Ironwood spending',async()=>{
  const directory=await state()
  let proofs=0
  const options={directory,wallet:async()=>({orchardOnly:true,transaction,fee:'10000'}),
    request:(_:string,opts:Parameters<PaymentRequest>[1])=>{if(opts.headers['PAYMENT-SIGNATURE'])proofs++;return offer()}}
  await assert.rejects(payOrder(grant,options),/uncertain/)
  assert.equal(proofs,0)
})

test('Bun CLI reports an existing Ironwood transaction once over HTTP and recognizes a completed order',async()=>{
  const home=await state()
  let submitted=0
  const server=Bun.serve({
    hostname:'127.0.0.1',port:0,
    fetch(req){
      const target=new URL(req.url)
      if(req.method!=='POST'||req.headers.get('authorization')!=='Bearer '+grant.agentToken||
         target.pathname!=='/api/dcx/pay/'+orderId||req.headers.get('origin')!==target.origin)
        return new Response(null,{status:403})
      const resource={url:req.url,description:'Active enrollment credential',mimeType:'application/json'}
      const header=req.headers.get('payment-signature')
      const result={status:'issued',order:{id:orderId,status:'issued',receipt}}
      if(!header)return submitted?Response.json(result):offer({...required,resource})
      const payment=JSON.parse(Buffer.from(header,'base64').toString())
      assert.deepEqual(payment,{x402Version:2,resource,accepted:required.accepts[0],payload:{transaction}})
      submitted++
      return Response.json(result,{headers:{'payment-response':encode(receipt)}})
    }
  })
  try{
    const policy={...grant,origin:server.url.origin,maxFee:'',transaction}
    for(const status of ['issued','already-issued']){
      const proc=Bun.spawn([process.execPath,join(import.meta.dir,'pay-agent.ts'),'--txid'],{
        env:{HOME:home},stdin:new Blob([JSON.stringify(policy)]),stdout:'pipe',stderr:'pipe'
      })
      const [result,err,code]=await Promise.all([new Response(proc.stdout).text(),new Response(proc.stderr).text(),proc.exited])
      assert.equal(code,0,err)
      assert.equal(JSON.parse(result).status,status)
      assert(!result.includes(grant.agentToken))
    }
    assert.equal(submitted,1)
  }finally{await server.stop(true)}
})
