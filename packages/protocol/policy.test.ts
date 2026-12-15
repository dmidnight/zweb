import {expect,test} from 'bun:test'
import {selectProfile} from './policy.ts'
const id=(v:number)=>'example/'+v+'#sha256:'+String(v).repeat(64)
const context={audience:'local',challenge:'unique',epoch:5,purpose:'seal'}
const policy={...context,allowed:[id(3),id(2)],required:[id(4)]}
const offer={...context,supported:[id(2),id(3),id(4)]}
test('local ordering wins and every participant must support the composition',()=>{
  expect(selectProfile(policy,[offer])).toBe(id(3))
  expect(selectProfile(policy,[offer,{...offer,supported:[id(4),id(2)]}])).toBe(id(2))
})
test('no fallback, stale authority, unknown critical behavior or substituted dependency',()=>{
  for(const patch of [{epoch:4},{epoch:6},{purpose:'read'},{challenge:'old'},{audience:'peer'},
    {critical:true},{supported:[id(1),id(4)]},{supported:[id(2)]},{supported:[id(2),id(4),id(2)]},
    {supported:[id(4),id(2).replace(/2$/,'3')]}])
    expect(()=>selectProfile(policy,[offer,{...offer,...patch}])).toThrow()
  expect(()=>selectProfile(policy,[])).toThrow()
  expect(()=>selectProfile({...policy,allowed:[]},[offer])).toThrow()
})
