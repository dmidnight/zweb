import {test,expect} from 'bun:test'
import {fixtureSigner,verifyFixtureSignature} from '../../scripts/fixture-signature.ts'
import {fingerprint,recordID,type RecordItem} from '../dwn/index.ts'
import {create,rotate} from '../identity/index.ts'
import {hash} from '../kernel/index.ts'
import {admin,advance,decode,deviceKey,encode,genesis,type Authority} from './authority.ts'
import {catchup,info,invoke,ProviderUnavailable} from './provider.ts'

const seed=(n:number)=>new Uint8Array(32).fill(n)
const controller=seed(1),successor=seed(2),device=seed(3),other=seed(4)
const signer=fixtureSigner(seed(5)),publicKeyJwk={kty:'AKP',alg:'ML-DSA-65',pub:signer.publicKey} as const
const origin='https://storage.example',pin=fingerprint(publicKeyJwk),service={origin,pin}
const bundle=create(controller,successor),devices=[admin(deviceKey(device)),admin(deviceKey(other))]
const authority=genesis(bundle,controller,devices,[service])
const ack={origin,publicKeyJwk}
const ciphertext=encode(new Uint8Array(64).fill(11)),id=recordID(ciphertext)
const transfer=encode(seed(9))
const request='zweb.dwn.request/1'
type Envelope={
  authority:Authority,device:string,at:number,nonce:string,signature:string,body:Record<string,unknown>
}

function record(deleted=false,account=bundle.did){
  const row={id,seq:deleted?2:1,createdAt:new Date().toISOString(),bytes:64,deleted}
  const body:RecordItem['receipt']['body']={profile:'zweb.storage/1',origin,account,at:row.createdAt,...row}
  const receipt={body,publicKeyJwk,signature:signer.sign(body)}
  return {...row,receipt,...(deleted?{transfer}:{prefix:encode(new Uint8Array(8).fill(11))})}
}

function proof(action:string,body:unknown,a=authority){
  const submitter=fixtureSigner(other)
  const did=bundle.did,head=a.events.at(-1)!.body.head,policyHash=hash(a.events.at(-1))
  const key=submitter.publicKey,at=Date.now(),nonce=encode(crypto.getRandomValues(new Uint8Array(32)))
  const signature=submitter.sign([request,did,head,policyHash,key,origin,pin,action,at,nonce,hash(body)])
  return {profile:request,did,head,policyHash,device:key,origin,pin,action,at,nonce,signature}
}

function written(a:Authority){
  const write=[[id,64]],part={transfer,cursor:0,next:null,write}
  const start={transfer,mode:'write',root:hash(['zweb.drive.part/1',transfer,'write',0,write,null]),
    count:1,bytes:64,provider:pin}
  return {command:start,proof:proof('start',start,a),parts:[{body:part,proof:proof('part',part,a)}]}
}

function page(item=record(),a=authority){
  const writes:Record<string,ReturnType<typeof written>>={}
  if(!item.deleted)writes[transfer]=written(a)
  return {items:[{...item,transfer}],head:item.seq,cursor:item.seq,more:false,publicKeyJwk,usedBytes:item.deleted?0:item.bytes,
    quotaBytes:null,storageMode:'self-hosted',deletions:{},writes}
}

async function server(reply:(action:string,input:Envelope)=>Response,run:(calls:string[])=>Promise<void>){
  const original=globalThis.fetch,calls:string[]=[]
  try{
    globalThis.fetch=Object.assign(async(url:unknown,options:RequestInit={})=>{
      const path=String(url)
      expect(path.startsWith(origin+'/api/edge/')).toBeTrue()
      expect(options).toMatchObject({method:'POST',credentials:'omit',mode:'cors',cache:'no-store',
        redirect:'error',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json'}})
      const action=path.split('/').at(-1)!
      const input:Envelope=JSON.parse(String(options.body))
      if(action==='info')expect(options.body).toBe('{}')
      calls.push(action)
      return reply(action,input)
    },original)
    await run(calls)
  }finally{globalThis.fetch=original}
}

test('a local device signs each independent operation and retry for the exact DID, policy, body and provider',async()=>{
  const nonces=new Set<string>()
  const command={transfer,mode:'write',root:hash(['zweb.drive.part/1',transfer,'write',0,[[id,64]],null]),
    count:1,bytes:64,provider:pin}
  await server((action,input)=>{
    if(action==='info')return Response.json(ack)
    expect(Object.keys(input).sort()).toEqual(['at','authority','body','device','nonce','signature'])
    expect(input.authority).toEqual(authority)
    expect(input.device).toBe(deviceKey(device))
    expect(Math.abs(Date.now()-input.at)).toBeLessThan(2000)
    expect(decode(input.nonce,32)).toHaveLength(32)
    expect(nonces.has(input.nonce)).toBeFalse()
    nonces.add(input.nonce)
    const event=authority.events[0]
    const projection=action==='part'?{transfer,cursor:0,next:null,write:[[id,64]]}:input.body
    const signed=[request,bundle.did,event.body.head,hash(event),input.device,origin,pin,action,input.at,input.nonce,hash(projection)]
    expect(verifyFixtureSignature(input.device,signed,input.signature)).toBeTrue()
    if(action==='part'){
      expect(input.body.write).toEqual([ciphertext])
      expect(verifyFixtureSignature(input.device,[...signed.slice(0,-1),hash(input.body)],input.signature)).toBeFalse()
    }
    expect(verifyFixtureSignature(input.device,[...signed.slice(0,-1),hash('changed')],input.signature)).toBeFalse()
    if(action==='start')expect(input.body).toEqual(command)
    if(action==='cancel')return Response.json({cancelled:true})
    const done=action==='part'
    return Response.json({transfer,cursor:done?1:0,head:done?1:0,done})
  },async calls=>{
    const scope=await info(origin)
    expect(scope).toEqual({...ack,account:''})
    const mutable={...command}
    const first=invoke(service,authority,device,'start',mutable,{scope})
    mutable.count=2
    await first
    await invoke(service,authority,device,'start',command,{scope})
    await invoke(service,authority,device,'part',{transfer,cursor:0,next:null,write:[ciphertext]},{scope})
    await invoke(service,authority,device,'cancel',{transfer},{scope})
    expect(calls).toEqual(['info','start','start','part','cancel'])
  })
})

test('invalid destinations, ungranted devices, changed keys and malformed requests fail before private data leaves',async()=>{
  const readOnly=advance(authority,device,{devices:[devices[0],{...devices[1],rights:['read']}]})
  const wrongKey={...publicKeyJwk,pub:deviceKey(seed(8))}
  await server(()=>Response.json({origin,publicKeyJwk:wrongKey}),async calls=>{
    for(const destination of ['http://storage.example',origin+'/',origin+'/path','https://owner@storage.example',
      origin+'?q=owner',origin+'#id','http://localhost.example']){
      await expect(info(destination)).rejects.toThrow()
    }
    await expect(invoke({...service,origin:'https://unknown.example'},authority,device,'policy',{})).rejects.toThrow()
    await expect(invoke(service,authority,seed(10),'policy',{})).rejects.toThrow()
    await expect(invoke(service,authority,device,'policy',{account:'not allowed'})).rejects.toThrow()
    await expect(invoke(service,readOnly,other,'part',{transfer,cursor:0,next:null,delete:[id]})).rejects.toThrow()
    await expect(invoke(service,readOnly,other,'cancel',{transfer})).rejects.toThrow()
    await expect(invoke(service,authority,device,'list',{}, {previous:readOnly})).rejects.toThrow()
    await expect(invoke(service,authority,device,'list',{}, {signal:AbortSignal.abort()})).rejects.toThrow()
    expect(calls).toHaveLength(0)
    const forged={...ack,account:''}
    await expect(invoke(service,authority,device,'policy',{}, {scope:forged})).rejects.toThrow(/pin/)
    expect(calls).toEqual(['info'])
  })
})

test('locked devices cannot continue signing after a pending provider identity lookup',async()=>{
  const current=device.slice()
  await server(()=>{current.fill(0);return Response.json(ack)},async calls=>{
    await expect(invoke(service,authority,current,'policy',{})).rejects.toThrow()
    expect(calls).toEqual(['info'])
  })
})

test('ambiguous, oversized and redirected replies are rejected, availability and authorization errors are distinct',async()=>{
  const raw=JSON.stringify(ack)
  const body=(s:string)=>new Response(s,{headers:{'Content-Type':'application/json'}})
  const malformed=[
    body(raw.replace('{','{"origin":"https://attacker.example",')),
    body(raw.replace('{"kty"','{"kty":"attacker","kty"')),
    new Response(raw),body(' '.repeat(4097)+raw),Response.redirect('https://attacker.example'),
    Response.json({...ack,origin:'https://attacker.example'}),
    Response.json({...ack,publicKeyJwk:{...publicKeyJwk,priv:'not public'}}),
    Response.json({error:'Sensitive name'},{status:403})
  ]
  await server(()=>malformed.shift()!,async()=>{
    while(malformed.length)await expect(info(origin)).rejects.toThrow(/^((?!Sensitive).)*$/)
  })
  await server(()=>Response.json({},{status:503}),async()=>{
    await expect(info(origin)).rejects.toBeInstanceOf(ProviderUnavailable)
  })
  await server(()=>{throw Error('offline')},async()=>{
    await expect(info(origin)).rejects.toBeInstanceOf(ProviderUnavailable)
  })
})

test('policy fetch accepts authorized catch-up, rejects rollback and only sends a withdrawal to retired providers',async()=>{
  const updated=advance(authority,device,{devices:[devices[0]]})
  const rotated=genesis(rotate(bundle,successor,seed(6)),successor,[devices[0]],[])
  let response=updated
  await server(action=>Response.json(action==='info'?ack:{authority:response}),async calls=>{
    const scope=await info(origin)
    expect((await invoke(service,authority,device,'policy',{},{scope})).authority).toEqual(updated)
    response=authority
    await expect(invoke(service,updated,device,'policy',{},{scope})).rejects.toThrow(/ollback/)
    response=rotated
    await invoke(service,rotated,device,'policy',{},{scope,previous:updated})
    await expect(invoke(service,rotated,device,'list',{},{scope,previous:updated})).rejects.toThrow()
    expect(calls).toEqual(['info','policy','policy','policy'])
  })
})

test('a local-only ancestor can catch up only at an explicitly pinned provider in the authenticated current policy',async()=>{
  const local=genesis(bundle,controller,devices)
  const current=advance(local,device,{services:[service]})
  const revoked=advance(current,device,{devices:[devices[1]]})
  const withdrawn=advance(current,device,{services:[]})
  const wrongProvider=advance(local,device,{services:[{origin,pin:hash('wrong pin')}]})
  const responses=[current,revoked,withdrawn,wrongProvider,authority]
  await server((action,input)=>{
    if(action==='info')return Response.json(ack)
    expect(action).toBe('policy')
    expect(input.authority).toEqual(local)
    expect(input.body).toEqual({})
    return Response.json({authority:responses.shift()})
  },async calls=>{
    await expect(invoke(service,local,device,'policy',{})).rejects.toThrow(/outside/)
    await expect(invoke(service,local,device,'list',{})).rejects.toThrow(/outside/)
    await expect(catchup(service,local,seed(10))).rejects.toThrow(/not authorized/)
    expect(calls).toHaveLength(0)
    const scope=await info(origin)
    expect(await catchup(service,local,device,{scope})).toEqual(current)
    for(let i=0;i<3;i++)await expect(catchup(service,local,device,{scope})).rejects.toThrow(/does not authorize/)
    await expect(catchup(service,local,device,{scope})).rejects.toThrow(/conflicting/)
    await expect(catchup({origin,pin:hash('wrong pin')},local,device,{scope})).rejects.toThrow(/pin/)
    expect(calls.at(-1)).toBe('info')
  })
})

test('list and read bind storage receipts to content, provider, cursor and the current DID',async()=>{
  const row=record(),file={...row,ciphertext}
  const responses=[
    Response.json(page(row)), Response.json(file),Response.json({items:[file]}),
    Response.json(page(record(false,'another account'))),Response.json({...page(row),cursor:0}),
    Response.json({...page(row),items:[row,row]}),
    new Response(JSON.stringify(page(row)).replace('"seq":1','"seq":1.0000000000000001'),{headers:{'content-type':'application/json'}}),
    Response.json({...file,ciphertext:encode(new Uint8Array(64).fill(20))}),
    Response.json({items:[{...file,receipt:{...row.receipt,signature:row.receipt.signature.slice(1)}}]})
  ]
  await server(action=>action==='info'?Response.json(ack):responses.shift()!,async()=>{
    const options={scope:await info(origin)}
    expect((await invoke(service,authority,device,'list',{},options)).items).toEqual([{...row,transfer}])
    expect(await invoke(service,authority,device,'read',{id},options)).toEqual(file)
    expect(await invoke(service,authority,device,'read',{ids:[id]},options)).toEqual({items:[file]})
    for(let i=0;i<4;i++)await expect(invoke(service,authority,device,'list',{},options)).rejects.toThrow()
    await expect(invoke(service,authority,device,'read',{id},options)).rejects.toThrow(/ciphertext/)
    await expect(invoke(service,authority,device,'read',{ids:[id]},options)).rejects.toThrow()
  })
})

test('a malicious provider cannot introduce a write without signed permission for each record and byte size',async()=>{
  const reader=advance(authority,device,{devices:[devices[0],{...devices[1],rights:['read']}]})
  const missing=page(),tampered=page(),unauthorized=page(record(),reader),historical=page()
  delete missing.writes[transfer]
  tampered.writes[transfer].parts[0].body.write[0][1]=63
  const responses=[missing,tampered,unauthorized,historical]
  await server(action=>Response.json(action==='info'?ack:responses.shift()),async()=>{
    const scope=await info(origin)
    for(let i=0;i<2;i++)await expect(invoke(service,authority,device,'list',{},{scope})).rejects.toThrow()
    await expect(invoke(service,reader,device,'list',{},{scope})).rejects.toThrow(/Unauthorized transfer/)
    const pending=await invoke(service,reader,device,'list',{},{scope})
    expect(pending.items).toHaveLength(0)
    expect(pending.unverified).toEqual(historical.items)
  })
})

function deletion(multipart=false){
  const row=record(true)
  const last={transfer,delete:[hash('another record')],cursor:1,next:null}
  const next=multipart?hash(['zweb.drive.part/1',transfer,'delete',1,[[last.delete[0],0]],null]):null
  const start={transfer,mode:'delete',root:hash(['zweb.drive.part/1',transfer,'delete',0,[[id,0]],next]),
    count:multipart?2:1,bytes:0,provider:pin}
  const part={transfer,delete:[id],cursor:0,next}
  const evidence={command:start,proof:proof('start',start),parts:[{body:part,proof:proof('part',part)}]}
  if(multipart)evidence.parts.push({body:last,proof:proof('part',last)})
  return {...page(row),deletions:{[transfer]:evidence}}
}

test('provider receipts alone cannot erase other copies, even with a valid signature for a different deletion',async()=>{
  const approved=deletion(),tampered=structuredClone(approved)
  tampered.deletions[transfer].parts[0].body.delete=[hash('unrelated')]
  const responses=[approved,page(record(true)),tampered]
  await server(action=>Response.json(action==='info'?ack:responses.shift()),async()=>{
    const options={scope:await info(origin)}
    expect((await invoke(service,authority,device,'list',{},options)).items).toEqual(approved.items)
    await expect(invoke(service,authority,device,'list',{},options)).rejects.toThrow()
    await expect(invoke(service,authority,device,'list',{},options)).rejects.toThrow()
  })
})

test('an earlier page of a multipart deletion still needs the signed final part to rule out cancellation',async()=>{
  const approved=deletion(true),interrupted=structuredClone(approved)
  interrupted.deletions[transfer].parts.pop()
  const responses=[approved,interrupted]
  await server(action=>Response.json(action==='info'?ack:responses.shift()),async()=>{
    const options={scope:await info(origin)}
    expect((await invoke(service,authority,device,'list',{},options)).items).toEqual(approved.items)
    await expect(invoke(service,authority,device,'list',{},options)).rejects.toThrow(/final signed/)
  })
})

test('historical deletes require a locally pinned epoch and a currently authorized signer before propagation',async()=>{
  const approved=deletion()
  const rotated=genesis(rotate(bundle,successor,seed(6)),successor,devices,[service])
  const revoked=advance(authority,device,{devices:[devices[0]]})
  await server(action=>Response.json(action==='info'?ack:approved),async()=>{
    const scope=await info(origin)
    for(const policy of [revoked,rotated]){
      const result=await invoke(service,policy,device,'list',{},{scope})
      expect(result.items).toHaveLength(0)
      expect(result.unverified).toEqual(approved.items)
    }
    const result=await invoke(service,rotated,device,'list',{},{scope,priorEpochs:[authority]})
    expect(result.items).toEqual(approved.items)
    expect(result.unverified).toHaveLength(0)
  })
})
