import {expect,test} from 'bun:test'
import {newPair,publicPair,open,seal} from './factory-envelope.ts'
import {signWorkload} from './workload.ts'

const writer=newPair(),reader=newPair(),other=newPair()
const sender=publicPair(writer),recipient=publicPair(reader)
const purpose='release/42/rebuild/1'
const body={source:'private context 🔑',bytes:850}
const box=seal(writer,recipient,purpose,body)

test('independent ML-DSA-65 and ML-KEM-768 keys bind randomized factory handoffs',()=>{
  expect(Buffer.from(sender.signing,'base64url')).toHaveLength(1952)
  expect(Buffer.from(recipient.exchange,'base64url')).toHaveLength(1184)
  expect(Buffer.from(box.signature,'base64url')).toHaveLength(3309)
  expect(open(reader,sender,purpose,box)).toEqual(body)
  expect(seal(writer,recipient,purpose,body).context).not.toBe(box.context)
  const reply=seal(reader,sender,purpose,false)
  expect(open(writer,recipient,purpose,reply)).toBe(false)
})

test('substitution, reflection, task confusion and self-delivery fail',()=>{
  expect(()=>open(reader,publicPair(other),purpose,box)).toThrow()
  expect(()=>open(other,sender,purpose,box)).toThrow()
  expect(()=>open(writer,recipient,purpose,box)).toThrow()
  expect(()=>open(reader,sender,purpose+'2',box)).toThrow()
  expect(()=>seal(reader,recipient,purpose,body)).toThrow()
  expect(()=>seal(reader,sender,'',body)).toThrow()
  expect(()=>seal(reader,{...sender,exchange:'02'+'ff'.repeat(32)},purpose,body)).toThrow()
  expect(()=>open(reader,{...sender,exchange:publicPair(other).exchange},purpose,box)).toThrow()
  expect(()=>open(reader,sender,purpose,{...box,signature:box.signature+'='})).toThrow()
  expect(()=>seal(reader,sender,purpose,'x'.repeat(32768))).toThrow()
})

test('tampering anywhere in an envelope fails the builder signature',()=>{
  const raw=Buffer.from(box.context,'base64url')
  for(let i=0;i<raw.length;i++){
    const corrupt=Buffer.from(raw)
    corrupt[i]^=1
    expect(()=>open(reader,sender,purpose,{...box,context:corrupt.toString('base64url')})).toThrow()
  }
},30000)

test('authenticated but invalid encapsulations, ciphertext, tags or encodings fail before use',()=>{
  const raw=Buffer.from(box.context,'base64url')
  const resign=(context:string)=>({context,signature:signWorkload(writer.secret,
    [['zweb.factory.context/1',sender,recipient,purpose],context])})
  expect(open(reader,sender,purpose,resign(box.context))).toEqual(body)
  for(const offset of [0,1088,1120,1132,raw.length-1]){
    const corrupt=Buffer.from(raw)
    corrupt[offset]^=1
    expect(()=>open(reader,sender,purpose,resign(corrupt.toString('base64url')))).toThrow()
  }
  for(const invalid of ['',box.context.slice(0,-2),box.context+'=']){
    expect(()=>open(reader,sender,purpose,resign(invalid))).toThrow()
  }
})
