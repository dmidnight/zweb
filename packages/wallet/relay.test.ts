import {expect,test} from 'bun:test'
import {get,put} from './relay.ts'

const origin='https://relay.example'
const slot='sha256:'+'1a'.repeat(32)
const ciphertext=Buffer.alloc(28,0xff).toString('base64url')
const invalidTail=ciphertext.slice(0,-1)+'x'
const tooLarge='A'.repeat((6_815_744+1)/3*4)

async function observed(run:(calls:{url:string,options:RequestInit}[])=>Promise<void>,
  reply:(n:number)=>Response) {
  const original=globalThis.fetch
  const calls:{url:string,options:RequestInit}[]=[]
  try {
    globalThis.fetch=Object.assign(async (url:unknown,options:RequestInit={})=>{
      calls.push({url:String(url),options})
      return reply(calls.length)
    },original)
    await run(calls)
  } finally {globalThis.fetch=original}
}

test('relay sends opaque slots and ciphertext only in credential-free POST bodies',async()=>{
  const expires=Date.now()+300_000
  await observed(async calls=>{
    await put(origin,slot,ciphertext,expires)
    expect(await get(origin,slot)).toBeNull()
    expect(await get(origin,slot)).toBe(ciphertext)
    expect(calls).toHaveLength(3)
    for(const [i,{url,options}] of calls.entries()) {
      expect(url).toBe(origin+'/api/edge/relay/'+(i===0?'put':'get'))
      expect(options.method).toBe('POST')
      expect(options.credentials).toBe('omit')
      expect(options.redirect).toBe('error')
      expect(options.referrerPolicy).toBe('no-referrer')
      expect(options.cache).toBe('no-store')
      const headers=new Headers(options.headers)
      expect(headers.get('content-type')).toMatch(/^application\/json/)
      expect(headers.has('authorization')||headers.has('cookie')).toBeFalse()
      expect(JSON.parse(String(options.body))).toEqual(i===0?{slot,ciphertext,expires}:{slot})
    }
  },n=>Response.json(n===1?{ok:true}:{ciphertext:n===2?null:ciphertext}))
})

test('invalid addresses, expired writes, bad ciphertext and cancelled requests never leave the device',async()=>{
  const now=Date.now()
  await observed(async calls=>{
    for(const invalid of ['http://relay.example','http://localhost.example','https://user@relay.example',
      origin+'/',origin+'?secret',origin+'#secret','file:///wallet']) {
      await expect(get(invalid,slot)).rejects.toThrow()
    }
    for(const bad of [slot.slice(1),slot.toUpperCase(),slot+'0','channel secret']) {
      await expect(get(origin,bad)).rejects.toThrow()
    }
    for(const expires of [now,now+400_000,now+1000.5,Infinity,String(now+300_000) as unknown as number])
      await expect(put(origin,slot,ciphertext,expires)).rejects.toThrow()
    for(const bad of [Buffer.alloc(27).toString('base64url'),invalidTail,ciphertext+'==',tooLarge])
      await expect(put(origin,slot,bad,now+300_000)).rejects.toThrow()
    await expect(get(origin,slot,AbortSignal.abort())).rejects.toThrow()
    expect(calls).toHaveLength(0)
  },()=>Response.json({ok:true}))
})

test('ambiguous writes replay the identical packet, with a bounded retry budget',async()=>{
  const local='http://localhost:4180'
  await observed(async calls=>{
    await put(local,slot,ciphertext,Date.now()+300_000)
    expect(calls).toHaveLength(3)
    expect(new Set(calls.map(c=>c.options.body)).size).toBe(1)
    expect(calls.every(c=>c.url===local+'/api/edge/relay/put')).toBeTrue()
  },n=>{
    if(n===1)throw new TypeError('connection closed')
    return n===2?new Response(null,{status:503}):Response.json({ok:true})
  })
  await observed(async calls=>{
    await expect(get(origin,slot)).rejects.toThrow()
    expect(calls).toHaveLength(3)
  },()=>new Response(null,{status:503}))
})

test('interrupted replies allow a retry but explicit throttling stops the request',async()=>{
  await observed(async calls=>{
    await put(origin,slot,ciphertext,Date.now()+300_000)
    expect(calls).toHaveLength(2)
    expect(calls[0]?.options.body).toBe(calls[1]?.options.body)
  },n=>n===1?new Response(new ReadableStream({start(c){ c.error(new Error('offline')) }}),
    {headers:{'content-type':'application/json'}}):Response.json({ok:true}))
  await observed(async calls=>{
    await expect(get(origin,slot)).rejects.toThrow('busy')
    expect(calls).toHaveLength(1)
  },()=>new Response(null,{status:429}))
})

test('relay conflicts are final and server-supplied secrets never appear in errors',async()=>{
  await observed(async calls=>{
    let error:unknown
    try {await put(origin,slot,ciphertext,Date.now()+300_000)} catch(e) {error=e}
    expect(error).toBeInstanceOf(Error)
    expect(String(error)).not.toContain(slot)
    expect(String(error)).not.toContain(ciphertext)
    expect(calls).toHaveLength(1)
  },()=>Response.json({error:slot+' '+ciphertext},{status:409}))
})

test('malformed or oversized relay responses are rejected',async()=>{
  const largest=tooLarge.slice(0,-1)
  await observed(async()=>{
    await put(origin,slot,largest,Date.now()+300_000)
    expect((await get(origin,slot))===largest).toBeTrue()
  },n=>Response.json(n===1?{ok:true}:{ciphertext:largest}))
  for(const bad of [{},{ciphertext:0},{ciphertext:invalidTail},{ciphertext,extra:true},{ciphertext:tooLarge}]) {
    await observed(async()=>{await expect(get(origin,slot)).rejects.toThrow()},()=>Response.json(bad))
  }
  await observed(async()=>{await expect(put(origin,slot,ciphertext,Date.now()+300_000)).rejects.toThrow()},
    ()=>Response.json({ok:false}))
})

test('relay replies contain exactly one JSON field and have bounded framing',async()=>{
  const json=(body:string,length?:string)=>new Response(body,{headers:{
    'content-type':'application/json',...(length?{'content-length':length}:{})
  }})
  await observed(async()=>expect(await get(origin,slot)).toBeNull(),()=>json(' { "ciphertext" : null } \n'))
  for(const reply of [
    ()=>json('{"ciphertext":null,"ciphertext":"'+ciphertext+'"}'),
    ()=>json('{"ciphertext":null}','9437185'),
    ()=>new Response('{"ciphertext":null}',{headers:{'content-type':'text/plain'}}),
    ()=>json('not JSON')
  ])await observed(async()=>{await expect(get(origin,slot)).rejects.toThrow()},reply)
  await observed(async()=>{await expect(put(origin,slot,ciphertext,Date.now()+300_000)).rejects.toThrow()},
    ()=>json('{"ok":false,"ok":true}'))
})
