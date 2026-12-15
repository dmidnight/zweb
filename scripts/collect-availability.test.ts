import {test,expect} from 'bun:test'
import {collect} from './collect-availability.ts'

const now=Date.parse('2026-01-01T00:00:00Z')
const at=now-360000
const digest=(x:string)=>'sha256:'+x.repeat(64)
const binding={deployment:digest('a'),image:digest('b')}
const sample={...binding,recoveries:[],coverage:[{at,commands:10,definitive5s:9,under750ms:5,expectedCommits:3}]}
const event={...binding,kind:'commit',id:digest('1'),at,projectedMs:5000,witnessedMs:300000}
async function* stream(...values:unknown[]){for(const value of values)yield JSON.stringify(value)}
test('joins individual deadline matches and never fills coverage gaps',async()=>{
  const {data,report}=await collect(sample,stream(event,{...event,id:digest('2'),projectedMs:5001},
    {...event,id:digest('3'),witnessedMs:null}),now)
  expect(data.minutes).toEqual([{at:new Date(at).toISOString(),commands:10,definitive5s:9,under750ms:5,
    committed:3,projected5s:2,witnessed5m:2,both:1}])
  expect(report.freeze).toBe(true)
  expect((await collect(sample,stream(event),now)).data.minutes).toHaveLength(0)
})
test('rejects duplicates, mixed deployments, private fields and gaps in required inputs',async()=>{
  await expect(collect(sample,stream(event,event),now)).rejects.toThrow()
  await expect(collect(sample,stream({...event,image:digest('f')}),now)).rejects.toThrow()
  await expect(collect(sample,stream({...event,token:'secret'}),now)).rejects.toThrow()
  await expect(collect({...sample,coverage:[{}]},stream(),now)).rejects.toThrow()
})
