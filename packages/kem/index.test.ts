import {expect,test} from 'bun:test'
import {pub,valid,encapsulate,decapsulate} from './index.ts'
import {instantiate} from './zweb_kem.js'
import {wasmBytes} from './asset.ts' with {type:'macro'}
import cases from '../../crates/kem/tests/acvp.json'

const randomSeed=()=>crypto.getRandomValues(new Uint8Array(64))

test('the WASM encapsulation matches the public ACVP ciphertext and secret',()=>{
  // Only this test supplies fixed coins. The package API always draws fresh entropy.
  const {ek,m,cSHA256,k}=cases.encapsulation
  const module=new WebAssembly.Module(Uint8Array.from(atob(wasmBytes()),c=>c.charCodeAt(0)))
  const {memory,api}=instantiate(module)
  try{
    const combined=api.kem_encapsulate(Buffer.from(ek,'hex'),Buffer.from(m,'hex'))
    if(!combined)throw Error('Failed to encapsulate ACVP input')
    expect(new Bun.CryptoHasher('sha256').update(combined.slice(0,1088)).digest('hex')).toBe(cSHA256)
    expect(Buffer.from(combined.slice(1088)).toString('hex')).toBe(k.toLowerCase())
  }finally{new Uint8Array(memory.buffer).fill(0)}
})

test('ML-KEM-768 WASM matches the ACVP public key and rejects noncanonical coefficients',()=>{
  const {d,z,ekSHA256}=cases.keyGen
  const recipient=pub(Buffer.from(d+z,'hex'))
  expect(new Bun.CryptoHasher('sha256').update(recipient).digest('hex')).toBe(ekSHA256)
  expect(valid(recipient)).toBe(true)
  expect(valid(Buffer.from(cases.encapsulation.ek,'hex'))).toBe(true)
  for(const invalid of [Buffer.from(cases.invalidKey.ek,'hex'),recipient.slice(1),new Uint8Array(1184),new Uint8Array(1185)]) {
    expect(valid(invalid)).toBe(false)
    expect(()=>encapsulate(invalid)).toThrow()
  }
})

test('independent encapsulations establish matching, separately owned secrets',()=>{
  const seed=randomSeed()
  const recipient=pub(seed)
  const a=encapsulate(recipient),b=encapsulate(recipient)
  expect(recipient.length).toBe(1184)
  expect(a.ciphertext.length).toBe(1088)
  expect(a.ciphertext.buffer.byteLength).toBe(1088)
  expect(a.shared.byteLength).toBe(32)
  expect(a.ciphertext).not.toEqual(b.ciphertext)
  expect(a.shared).not.toEqual(b.shared)
  expect(decapsulate(seed,a.ciphertext)).toEqual(a.shared)
  expect(decapsulate(seed,b.ciphertext)).toEqual(b.shared)
  expect(pub(seed)).toEqual(recipient)
})

test('strict seed and ciphertext bounds with implicit rejection of modified ciphertexts',()=>{
  const seed=randomSeed()
  const {ciphertext,shared}=encapsulate(pub(seed))
  for(const invalid of [seed.slice(1),new Uint8Array(65),new Uint8Array(64),seed.slice().fill(0,0,32),seed.slice().fill(0,32)]) {
    expect(()=>pub(invalid)).toThrow()
    expect(()=>decapsulate(invalid,ciphertext)).toThrow()
  }
  expect(()=>decapsulate(seed,ciphertext.slice(1))).toThrow()
  expect(()=>decapsulate(seed,new Uint8Array(1089))).toThrow()
  expect(decapsulate(randomSeed(),ciphertext)).not.toEqual(shared)
  for(const position of [0,959,960,1087]){
    const altered=ciphertext.slice()
    altered[position]^=1
    const rejected=decapsulate(seed,altered)
    expect(rejected.length).toBe(32)
    expect(rejected).not.toEqual(shared)
    expect(decapsulate(seed,altered)).toEqual(rejected)
  }
})
