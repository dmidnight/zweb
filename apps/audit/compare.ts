import {deepStrictEqual,ok} from 'node:assert'
const load=async(name:string):Promise<unknown[]>=>{
 const raw:unknown=await Bun.file(import.meta.dir+'/fixtures/'+name+'.json').json()
 ok(Array.isArray(raw))
 return raw
}
const expected=await load('expected'),actual=await load('actual')
deepStrictEqual(expected.length,actual.length)
for(const [i,x] of expected.entries())deepStrictEqual(actual[i],x)
console.log('All '+actual.length+' decisions match.')
