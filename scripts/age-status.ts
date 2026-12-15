// Run on the trusted issuer host. Only the status snapshot leaves that host.
import {lstatSync,readFileSync,writeFileSync,renameSync} from 'node:fs'
import {isAbsolute,resolve} from 'node:path'
import {hash,keypair,generatePrivateJwk} from '../packages/kernel/index.ts'

const [op,secret,issuerPath,out,...extra]=Bun.argv.slice(2)
if(!secret||!isAbsolute(secret)||extra.length)throw Error('Expected an absolute signing key path')
if(op==='init'&&!issuerPath&&!out){
  const jwk=generatePrivateJwk()
  writeFileSync(secret,JSON.stringify(jwk),{mode:0o600,flag:'wx'})
  console.log(hash(keypair(jwk).publicKey))
}else{
  if(!['active','suspend'].includes(op)||!issuerPath||!out||![issuerPath,out].every(isAbsolute))
    throw Error('Expected active|suspend /private/status-key /private/public.json /publish/status.json')
  const stat=lstatSync(secret)
  if(!stat.isFile()||(stat.mode&0o077))throw Error('Protect the key with owner-only permissions')
  const jwk=JSON.parse(readFileSync(secret,'utf8'))
  const issuer=JSON.parse(readFileSync(issuerPath,'utf8'))
  if(!issuer.publicKey?.p_key?.n||issuer.pin!==hash(issuer.publicKey))throw Error('Invalid age issuer')
  const {publicKey,sign}=keypair(jwk)
  const issuedAt=Math.floor(Date.now()/1000)
  const status={profile:'zweb.age.issuer-status/1',issuerPin:issuer.pin,active:op==='active',issuedAt,expiresAt:issuedAt+300}
  const tmp=out+'.'+crypto.randomUUID()
  if([secret,issuerPath].some(p=>resolve(p)===resolve(out)))throw Error('Use a separate status file')
  writeFileSync(tmp,JSON.stringify({status,key:publicKey,signature:sign(status)}),{mode:0o644,flag:'wx'})
  renameSync(tmp,out)
}
