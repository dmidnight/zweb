import {expect,test} from 'bun:test'
import {reviewerFixture as keys} from './review-fixture.ts'
import {chmodSync,existsSync,mkdtempSync,readFileSync,rmSync,statSync,symlinkSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {sha} from './qualification.ts'
import {request,checkPacket,install} from './review.ts'
import {publicPin} from './release-signature.ts'
import {signManifest} from './attest.ts'

const binding={commit:'f'.repeat(40),manifest:sha('manifest'),image:'sha256:'+sha('image'),report:sha('report')}
const evidence=Buffer.from('disposable test only')
function fixture(){
  const {publicKey,sign}=keys()
  const context={gate:'A01',binding,releaseKey:keys().publicKey,reviewer:publicKey}
  const statement=request(context.gate,binding,evidence,100,90)
  const packet={statement,evidence,signature:sign(statement)}
  return {context,packet}
}
test('draft requires a bounded lifetime, known gate and nonempty evidence',()=>{
  for(const ttl of [0,NaN,0.5,2592001])expect(()=>request('A01',binding,evidence,100,ttl)).toThrow()
  for(const gate of ['../A01','constructor','A33'])expect(()=>request(gate,binding,evidence,100,90)).toThrow()
  expect(()=>request('A01',binding,Buffer.alloc(0),100,90)).toThrow()
})
test('offline verification binds exact bytes, signer, current image and expiry',()=>{
  const {context,packet}=fixture()
  checkPacket(context,packet,150)
  expect(()=>checkPacket(context,packet,190)).toThrow()
  expect(()=>checkPacket({...context,gate:'A02'},packet,150)).toThrow()
  expect(()=>checkPacket({...context,releaseKey:context.reviewer},packet,150)).toThrow()
  expect(()=>checkPacket({...context,binding:{...binding,image:'sha256:'+sha('other')}},packet,150)).toThrow()
  expect(()=>checkPacket(context,{...packet,statement:packet.statement.subarray(0,-1)},150)).toThrow()
  expect(()=>checkPacket(context,{...packet,evidence:Buffer.from('changed')},150)).toThrow()
})
test('only distinct ML-DSA-65 public SPKIs and detached signatures can authorize reviews',()=>{
  const {context,packet}=fixture()
  const pin=context.reviewer
  const crlf=pin.replaceAll('\n','\r\n')
  expect(publicPin(crlf).id).toBe(publicPin(pin).id)
  expect(publicPin(pin).key.byteLength).toBe(1952)
  expect(packet.signature.length).toBe(3309)
  expect(()=>checkPacket({...context,releaseKey:crlf},packet,150)).toThrow()
  const der=Buffer.from(pin.split('\n').slice(1,-2).join(''),'base64')
  const pem=(data:Buffer)=>['-----BEGIN PUBLIC KEY-----',...data.toString('base64').match(/.{1,64}/g)!,'-----END PUBLIC KEY-----',''].join('\n')
  const wrongAlgorithm=Buffer.from(der)
  wrongAlgorithm[16]^=1
  const zero=Buffer.from(der)
  zero.fill(0,zero.length-1952)
  for(const malformed of [pin+pin,pin.replaceAll('PUBLIC','PRIVATE'),pem(wrongAlgorithm),
    pem(zero),pem(der.subarray(0,-1)),pem(Buffer.concat([der,Buffer.of(0)]))])
    expect(()=>publicPin(malformed)).toThrow()
  for(const signature of [Buffer.alloc(64),Buffer.alloc(3309),packet.signature.subarray(1),
    Buffer.concat([packet.signature,Buffer.of(0)]),Buffer.from(packet.signature.toString('base64'))])
    expect(()=>checkPacket(context,{...packet,signature},150)).toThrow()
})
test('private import does not follow destination symlinks or overwrite on invalid signatures',()=>{
  const {context,packet}=fixture()
  const root=mkdtempSync(join(tmpdir(),'review-'))
  const dir=join(root,'reviews')
  try{
    symlinkSync(root,dir)
    expect(()=>install(context,packet,150,root)).toThrow()
    expect(existsSync(join(root,'A01.json'))).toBe(false)
    rmSync(dir)
    install(context,packet,150,root)
    expect(statSync(dir).mode&0o077).toBe(0)
    expect(()=>install(context,{...packet,signature:Buffer.alloc(64)},150,root)).toThrow()
    for(const [name,data] of Object.entries({json:packet.statement,evidence,sig:packet.signature})){
      const path=join(dir,'A01.'+name)
      expect(readFileSync(path)).toEqual(data)
      expect(statSync(path).mode&0o077).toBe(0)
    }
  }finally{rmSync(root,{recursive:true,force:true})}
})
test('offline publisher rejects a shared key file or symlink before signing',()=>{
  const root=mkdtempSync(join(tmpdir(),'publisher-'))
  try{
    const file=join(root,'fixture')
    writeFileSync(file,'unusable fixture')
    chmodSync(file,0o640)
    expect(()=>signManifest(file,evidence)).toThrow('owner-only')
    chmodSync(file,0o600)
    symlinkSync(file,file+'.link')
    expect(()=>signManifest(file+'.link',evidence)).toThrow('owner-only')
  }finally{rmSync(root,{recursive:true,force:true})}
})
