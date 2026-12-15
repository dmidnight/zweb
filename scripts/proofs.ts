// Issuer-side only. Holders never send their link secrets to this process.
import {lstatSync,mkdirSync,readFileSync,writeFileSync,renameSync} from 'node:fs'
import {join,resolve,isAbsolute} from 'node:path'
import {hash} from '../packages/kernel/index.ts'
const bin=resolve(import.meta.dir,'../crates/proofs/target/release/zweb-proofs')
function execute(cmd:object){
 const p=Bun.spawnSync([bin],{stdin:Buffer.from(JSON.stringify(cmd)),stderr:'pipe',timeout:120000})
 if(!p.success)throw Error('Proof operation failed')
 return JSON.parse(p.stdout.toString())
}
function write(path:string,data:unknown){
 writeFileSync(path,JSON.stringify(data)+'\n',{mode:0o600,flag:'wx'})
}
function read(path:string){
 const stat=lstatSync(path)
 if(!stat.isFile()||stat.uid!==process.getuid?.()||stat.mode&0o077||stat.nlink!==1||stat.size>98304)throw Error('Unsafe file')
 return JSON.parse(readFileSync(path,'utf8'))
}
function issuer(){
 const [op,dir,out,...extra]=Bun.argv.slice(2)
 if(extra.length||!dir||!out||!isAbsolute(dir)||!isAbsolute(out))throw Error('Arguments')
 if(op==='init')mkdirSync(dir,{mode:0o700})
 const stat=lstatSync(dir)
 if(!stat.isDirectory()||stat.uid!==process.getuid?.()||stat.mode&0o077)throw Error('Unsafe issuer directory')
 const path=join(dir,'key')
 if(op==='init')write(path,execute({op:'keygen'}))
 const {publicKey,privateKey,keyProof}=read(path)
 const pin=hash(publicKey)
 if(op==='init')write(out,{publicKey,pin})
 else if(op==='offer'){
  const {nonce}=execute({op:'offer'})
  const id=crypto.randomUUID()
  const expiresAt=Date.now()+15*60_000
  write(join(dir,id),{nonce,expiresAt})
  write(out,{id,nonce,publicKey,keyProof,expiresAt})
 }else if(op==='issue'){
  // Feed a protected input document through stdin after verifying the holder.
  const {response,birthDate,validUntil}=JSON.parse(readFileSync(0,'utf8'))
  const {id,request}=response
  if(typeof id!=='string'||!/^[a-f0-9-]{36}$/.test(id))throw Error('Invalid ID')
  const current=join(dir,id)
  const consumed=current+'.used'
  renameSync(current,consumed)
  const {nonce,expiresAt}=read(consumed)
  if(Date.now()>=expiresAt)throw Error('Expired issuance')
  const today=new Date().toISOString().slice(0,10)
  const issued=execute({op:'issue',publicKey,privateKey,nonce,request,birthDate,validUntil,today})
  write(out,{id,issued})
 }else throw Error('Unknown operation')
 console.log('Issuer fingerprint',pin)
}
if(import.meta.main){
 process.umask(0o077)
 try{issuer()}catch{
  console.error('Issuance failed. Check the protected files, unused offer, verified dates and native proof build. Issue a new offer before retrying.')
  process.exitCode=1
 }
}
