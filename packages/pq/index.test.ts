import {expect,test} from 'bun:test'
import {jwk,pub,sign,validKey,verify,verifyJwk} from './index.ts'

// Public test seeds only. Never reuse the fixture keys.
const seed=new Uint8Array(32).fill(42)
const msg=new Uint8Array([122,119,101,98,0,255,128,33,0])
const key=jwk(seed)
const proof=sign(seed,msg)
const encoded=Buffer.from(proof).toString('base64url')

test('the signature covers all bytes of the original transcript',()=>{
  const pk=pub(seed)
  expect(pk.length).toBe(1952)
  expect(proof.length).toBe(3309)
  expect(key).toEqual({kty:'AKP',alg:'ML-DSA-65',pub:Buffer.from(pk).toString('base64url')})
  expect(verify(pk,msg,proof)).toBeTrue()
  expect(verify(pk,msg.subarray(1),proof)).toBeFalse()
  expect(verify(pub(new Uint8Array(32).fill(43)),msg,proof)).toBeFalse()
  const changed=proof.slice()
  changed[0]^=1
  expect(verify(pk,msg,changed)).toBeFalse()
  expect(verify(pk,msg,proof.subarray(1))).toBeFalse()
  expect(verify(pk.subarray(1),msg,proof)).toBeFalse()
  expect(verify(pk,msg,new Uint8Array(proof.length))).toBeFalse()
  expect(seed.every(n=>n===42)).toBeTrue()
})

test('AKP verification admits public metadata and rejects ambiguous encodings or private material',()=>{
  const extended={...key,kid:'signer',use:'sig',key_ops:['verify']}
  expect(validKey(extended)).toBeTrue()
  expect(verifyJwk(extended,msg,encoded)).toBeTrue()
  // A 1952-byte value leaves two unused bits in the final symbol.
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  const alias=key.pub.slice(0,-1)+alphabet[alphabet.indexOf(key.pub.at(-1)!)^1]
  expect(Buffer.from(alias,'base64url')).toEqual(Buffer.from(key.pub,'base64url'))
  for(const bad of [
    {},undefined,null,true,[],key.pub,Object.create(key),{...key,alg:'ML-DSA-44'},
    {...key,kty:'EC'},{...key,pub:alias},{...key,pub:key.pub+'='},{...key,pub:'A'.repeat(key.pub.length)},
    {...key,pub:key.pub.slice(0,-1)},{...key,priv:'secret'},{...key,d:'secret'},{...key,x:'alternate key'},
    {...key,use:'enc'},{...key,kid:''},{...key,key_ops:[]},{...key,key_ops:['verify','verify']},
    {...key,key_ops:'verify'},{...key,key_ops:['sign']},{...key,unsupported:true}
  ]){
    expect(validKey(bad)).toBeFalse()
    expect(verifyJwk(bad,msg,encoded)).toBeFalse()
  }
  for(const bad of ['',encoded+'=',encoded.slice(0,-1),encoded.replace('-','+'),encoded.replace('_','/'),' '+encoded.slice(1)]){
    expect(verifyJwk(key,msg,bad)).toBeFalse()
  }
})

test('signing rejects invalid seeds and enforces service transcript bounds before allocation',()=>{
  for(const invalid of [new Uint8Array(31),new Uint8Array(32),new Uint8Array(33)]){
    expect(()=>pub(invalid)).toThrow()
    expect(()=>sign(invalid,msg)).toThrow()
  }
  for(const invalid of [new Uint8Array(0),new Uint8Array(32*1024*1024+1)]){
    expect(()=>sign(seed,invalid)).toThrow()
    expect(verify(pub(seed),invalid,proof)).toBeFalse()
  }
  const large=new Uint8Array(1024*1024+1)
  expect(verify(pub(seed),large,sign(seed,large))).toBeTrue()
})
