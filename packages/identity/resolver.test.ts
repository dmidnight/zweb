import {test,expect} from 'bun:test'
import {create,rotate,verify} from './index.ts'
import {fetchBundle,resolve} from './resolver.ts'

const seed=(i:number)=>new Uint8Array(32).fill(i)
const first=create(seed(1),seed(2))
const {did}=first
const second=rotate(first,seed(2),seed(3))
const fork=rotate(first,seed(2),seed(4))
const latest=rotate(second,seed(3),seed(5))
const pin=verify(second).head
const other=create(seed(8),seed(9))

test('select verified extensions with no implicit freshness or fork tie breaker',()=>{
  for(const chain of [[first,latest,second],[latest,second,first]]){
    expect(resolve(did,chain,pin)).toEqual({status:'self-certified',bundle:latest,head:verify(latest).head,invalid:0})
    expect(resolve(did,[...chain,fork],pin)).toEqual({status:'conflicted',invalid:0})
  }
  expect(resolve(did,[first],pin)).toEqual({status:'stale',invalid:0})
  expect(resolve(did,[fork],pin)).toEqual({status:'stale',invalid:0})
  expect(resolve(did,[null,other,{}])).toEqual({status:'unavailable',invalid:3})
  expect(resolve(did,[{...fork,secret:1},first]).invalid).toBe(1)
})

test('mirror fetch is bounded, cookie-free and validates the exact subject',async()=>{
  const original=globalThis.fetch
  let result=()=>Response.json(first)
  const url='https://mirror.example/kel.json'
  const read=()=>fetchBundle(url,did)
  let calls=0
  try{
    globalThis.fetch=Object.assign(async (_input:unknown,options?:RequestInit)=>{
      calls++
      expect(options?.credentials).toBe('omit')
      expect(options?.redirect).toBe('error')
      expect(options?.referrerPolicy).toBe('no-referrer')
      expect(options?.signal).toBeTruthy()
      return result()
    },original)
    for(const unsafe of ['http://remote.example/','http://localhost.example/','https://me@example.org','file:///path']){
      await expect(fetchBundle(unsafe,did)).rejects.toThrow()
    }
    expect(calls).toBe(0)
    expect(await read()).toEqual(first)
    expect(await fetchBundle('http://localhost:4180/kel.json',did)).toEqual(first)
    result=()=>Response.json(other)
    await expect(read()).rejects.toThrow('another identity')
    result=()=>new Response('{"did":"fake",'+JSON.stringify(first).slice(1))
    await expect(read()).rejects.toThrow('Duplicate')
    result=()=>new Response(null,{status:302})
    await expect(read()).rejects.toThrow()
    result=()=>new Response(new ReadableStream({start(controller){
      controller.enqueue(new Uint8Array(1024*1024))
      controller.enqueue(new Uint8Array(1))
      controller.close()
    }}))
    await expect(read()).rejects.toThrow('1 MiB')
    result=()=>new Response(JSON.stringify(first),{headers:{'content-length':'1048577'}})
    await expect(read()).rejects.toThrow('1 MiB')
  }finally{globalThis.fetch=original}
})
