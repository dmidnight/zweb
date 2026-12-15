import { test, expect } from 'bun:test'
import { evaluateAvailability } from './availability.ts'

const end = Date.UTC(2026,4,1)
const now = end + 300000
const iso = (time:number) => new Date(time).toISOString()
const digest = 'sha256:'+'a'.repeat(64)
function sample() {
  const minutes = Array.from({length:43200},(_,i)=>({
    at:iso(end-(43200-i)*60000),commands:100,definitive5s:100,under750ms:95,
    committed:100,projected5s:100,witnessed5m:99,both:99
  }))
  const recoveries = ['zone','site'].map(scope=>({
    at:iso(end),scope,lostAcknowledged:0,lostProtected:0,ordinaryLossMs:300000,
    restoreMs:14400000,verified:true,fenced:true,evidence:digest
  }))
  return {profile:'zweb.availability/1',end:iso(end),minutes,recoveries,image:digest,deployment:digest}
}

test('availability requires a full rolling window, observed work and current recovery evidence',()=>{
  expect(evaluateAvailability(undefined,now)).toMatchObject({status:'unknown',freeze:true})
  const data = sample()
  expect(evaluateAvailability(data,now)).toMatchObject({status:'passed',freeze:false,page:false})
  expect(evaluateAvailability(data,now+3600001)).toMatchObject({status:'partial',freeze:true})
  data.recoveries.pop()
  expect(evaluateAvailability(data,now).status).toBe('partial')
  data.minutes.splice(9,1)
  expect(evaluateAvailability(data,now)).toMatchObject({status:'partial',missingMinutes:1,page:null})
  data.minutes.length=0
  expect(evaluateAvailability(data,now).status).toBe('unknown')
})

test('availability rejects duplicates, immature windows, fields outside the schema and impossible intersections',()=>{
  const data=sample()
  expect(()=>evaluateAvailability(data,now-1)).toThrow()
  expect(()=>evaluateAvailability({...data,extra:'not allowed'},now)).toThrow()
  data.minutes[1].at=data.minutes[0].at
  expect(()=>evaluateAvailability(data,now)).toThrow()
  data.minutes[0].both=98
  data.minutes.length=1
  expect(()=>evaluateAvailability(data,now)).toThrow()
})

test('joint projection and witness coverage and nearest-rank latency are enforced',()=>{
  const data=sample()
  Object.assign(data.minutes[0],{under750ms:94,projected5s:99,both:98})
  expect(evaluateAvailability(data,now)).toMatchObject({
    status:'failed',freeze:true,failures:['p95 latency','projection and witness']
  })
})

test('sliding hour crosses a UTC hour boundary, exact budget freezes, exceeding fails',()=>{
  const data=sample()
  for(let i=56;i<61;i++) Object.assign(data.minutes[i],{definitive5s:0,under750ms:0})
  expect(evaluateAvailability(data,now)).toMatchObject({page:true,peakHourMisses:500,remainingErrors:3820})
  for(let i=0;i<43200;i++) Object.assign(data.minutes[i],{definitive5s:i%10===0?99:100,under750ms:95})
  expect(evaluateAvailability(data,now)).toMatchObject({status:'passed',remainingErrors:0,freeze:true})
  data.minutes[0].definitive5s=98
  expect(evaluateAvailability(data,now)).toMatchObject({status:'failed',remainingErrors:-1,freeze:true})
})

test('recovery losses, missed deadlines and unfenced restores fail even with incomplete telemetry',()=>{
  const data=sample()
  data.minutes.length=0
  Object.assign(data.recoveries[0],{lostAcknowledged:1,fenced:false})
  Object.assign(data.recoveries[1],{lostProtected:1,ordinaryLossMs:300001,restoreMs:14400001})
  expect(evaluateAvailability(data,now)).toMatchObject({
    status:'failed',failures:['unverified recovery','zone commit loss','protected group loss','ordinary recovery point','restore time']
  })
})
