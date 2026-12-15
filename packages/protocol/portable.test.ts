import {expect,test} from 'bun:test'
import {wireDigest} from './portable.ts'
import cases from '../../contracts/portable-vectors.json'

for(const c of cases)test('portable wire / '+c.name,()=>{
  const digest=()=>wireDigest(c.profile,Buffer.from(c.hex,'hex'))
  if(c.digest===null)expect(digest).toThrow()
  else expect(digest()).toBe(c.digest)
})
