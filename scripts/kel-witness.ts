#!/usr/bin/env bun
import {Database} from 'bun:sqlite'
import {closeSync,openSync,lstatSync,readFileSync} from 'node:fs'
import {parseExport} from '../apps/verifier/index.ts'
import {publicKey,type Bundle} from '../packages/identity/index.ts'
import {challenge,validateRequest,signCheckpoint,verifyReceipts} from '../packages/identity/witness.ts'

const profile='zweb.solo.witness/1'
function read(path:string){
  if(lstatSync(path).size>2*1024*1024)throw Error('Oversized checkpoint input')
  return parseExport(new TextDecoder('utf-8',{fatal:true}).decode(readFileSync(path)))
}
export function init(path:string){
  closeSync(openSync(path,'wx',0o600))
  const db=new Database(path,{readwrite:true})
  const seed=crypto.getRandomValues(new Uint8Array(32))
  try {
    db.transaction(()=>{
      db.run('CREATE TABLE signer(id INTEGER PRIMARY KEY CHECK (id=1), profile TEXT NOT NULL, seed BLOB NOT NULL CHECK (length(seed)=32))')
      db.run('CREATE TABLE history(did TEXT NOT NULL, version INTEGER NOT NULL, raw TEXT NOT NULL, PRIMARY KEY(did,version)) WITHOUT ROWID')
      db.query('INSERT INTO signer VALUES(1,?,?)').run(profile,seed)
    }).immediate()
    return publicKey(seed)
  }finally{seed.fill(0);db.close()}
}
export function receipt(path:string,bundle:unknown,request:unknown){
  const file=lstatSync(path)
  if(!file.isFile() || file.uid!==process.getuid?.() || file.nlink!==1 || (file.mode & 0o077)!==0)
    throw Error('Expected private witness database')
  const {did,keys,version}=validateRequest(bundle,request)
  const {events}=bundle as Bundle
  const db=new Database(path,{readwrite:true})
  let seed:Uint8Array|undefined
  try{
    db.run('PRAGMA busy_timeout = 5000')
    db.run('PRAGMA synchronous = FULL')
    seed=db.query<{seed:Uint8Array},[string]>('SELECT seed FROM signer WHERE id=1 AND profile=?').get(profile)?.seed
    if(!seed || !keys.includes(publicKey(seed)))throw Error('Unpinned witness')
    // BEGIN IMMEDIATE serializes read/compare/append across processes.
    db.transaction(()=>{
      const saved=db.query<{version:number,raw:string},[string]>('SELECT version,raw FROM history WHERE did=? ORDER BY version').all(did)
      if(saved.length>version)throw Error('Rollback refused')
      if(saved.some((row,i)=>row.version!==i+1 || row.raw!==events[i].raw))throw Error('Conflicting history refused')
      const append=db.query('INSERT INTO history(did,version,raw) VALUES (?,?,?)')
      for(let i=saved.length;i<version;i++)append.run(did,i+1,events[i].raw)
    }).immediate()
    return signCheckpoint(bundle,request,seed)
  }finally{seed?.fill(0);db.close()}
}
function main([action,...args]:string[]){
  const [a,b,c,...tail]=args
  if(action==='init' && args.length===1)return init(a)
  if(action==='challenge' && args.length===5)return challenge(read(a),args.slice(1))
  if(action==='receipt' && args.length===3)return receipt(a,read(b),read(c))
  if(action==='verify' && [5,6].includes(args.length))return verifyReceipts(read(a),read(b),[c,...tail].map(read))
  throw Error('Expected init DB | challenge BUNDLE KEY1 KEY2 KEY3 KEY4 | receipt DB BUNDLE REQUEST | verify BUNDLE REQUEST R1 R2 R3 [R4]')
}
if(import.meta.main){
  try{
    const result=main(Bun.argv.slice(2))
    console.log(typeof result==='string'?result:JSON.stringify(result))
  }catch(error){
    console.error(error instanceof Error?error.message:'Checkpoint failure')
    process.exitCode=1
  }
}
