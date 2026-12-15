import {expect,test} from 'bun:test'
import {generateKeyPairSync,sign} from 'node:crypto'
import {existsSync,mkdtempSync,readFileSync,rmSync,statSync,symlinkSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {sha} from './qualification.ts'
import {request,checkPacket,install} from './review.ts'

const binding={commit:'f'.repeat(40),manifest:sha('manifest'),image:'sha256:'+sha('image'),report:sha('report')}
const evidence=Buffer.from('disposable test only')
function fixture(){
  const keys=()=>generateKeyPairSync('ed25519',{publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}})
  const {publicKey,privateKey}=keys()
  const context={gate:'A01',binding,releaseKey:keys().publicKey,reviewer:publicKey}
  const statement=request(context.gate,binding,evidence,100,90)
  const packet={statement,evidence,signature:sign(null,statement,privateKey)}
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
