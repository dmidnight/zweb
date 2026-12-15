import {test,expect} from 'bun:test'
import {createHash,randomBytes} from 'node:crypto'
import {jwk,sign} from '../packages/pq/index.ts'
import {verifyIdentity} from './verify-identity.ts'

const alias=Buffer.alloc(32,1).toString('base64url')
const did='did:web:localhost%3A4180:identities:'+alias
const url='http://localhost:4180/identities/'+alias+'/did.json'
const canonical=(value:unknown)=>JSON.stringify(value,['alg','at','did','digest','kid','kind','kty','previous','proof','protocol','pub','publicKeyJwk','successor','typ','version'])
const digest=(value:unknown)=>'sha256:'+createHash('sha256').update(canonical(value)).digest('hex')
const encode=(value:unknown)=>Buffer.from(canonical(value)).toString('base64url')
function signer(version:number){
  const seed=randomBytes(32)
  const kid=did+'#key-'+version
  function jws(kind:string,statement:unknown){
    const data=encode({alg:'ML-DSA-65',kid,typ:'web5-identity+jws'})+'.'+encode({protocol:'web5.identity/1',kind,digest:digest(statement)})
    return data+'.'+Buffer.from(sign(seed,Buffer.from(data))).toString('base64url')
  }
  return {kid,publicKeyJwk:jwk(seed),jws}
}
const first=signer(1),next=signer(2)
function entry(key:ReturnType<typeof signer>,version:number,previous:string|null,prior?:ReturnType<typeof signer>){
  const statement={at:new Date().toISOString(),kid:key.kid,publicKeyJwk:key.publicKeyJwk,did,previous,version}
  return {...statement,proof:key.jws('proof',statement),successor:prior?.jws('successor',statement)??null}
}
const root=entry(first,1,null)
const rotated=entry(next,2,digest(root),first)
function snapshot(...history:typeof root[]){
  const {kid,publicKeyJwk}=history.at(-1)!
  const document={'@context':['https://www.w3.org/ns/did/v1','https://w3id.org/security/suites/jws-2020/v1'],
    id:did,verificationMethod:[{id:kid,type:'JsonWebKey2020',controller:did,publicKeyJwk}],
    authentication:[kid],assertionMethod:[kid]}
  return {did,url,local:true,version:history.length,history,document}
}

test('wallet identity verifies old and new key signatures and a prior digest',()=>{
  const start=verifyIdentity(snapshot(root))
  expect(start.pinMatched).toBe(false)
  expect(start.head).toBe(digest(root))
  const result=verifyIdentity(snapshot(root,rotated),start.head)
  expect(result.pinMatched).toBe(true)
  expect(result.head).toBe(digest(rotated))
  expect(()=>verifyIdentity(snapshot(root),result.head)).toThrow(/rollback/)
})
test('reject rewritten links, wrong possession and transition signatures',()=>{
  for(const change of [{proof:root.proof},{previous:null},{successor:null},{successor:rotated.proof},
    {version:3},{publicKeyJwk:first.publicKeyJwk},{proof:rotated.proof+'='}]){
    expect(()=>verifyIdentity(snapshot(root,{...rotated,...change}))).toThrow()
  }
  const fake=entry(next,2,digest(root),signer(1))
  expect(()=>verifyIdentity(snapshot(root,fake))).toThrow(/successor signature/)
})
test('reject substituted resolution metadata or older document',()=>{
  const latest=snapshot(root,rotated)
  expect(()=>verifyIdentity({...latest,document:snapshot(root).document})).toThrow(/Document/)
  expect(()=>verifyIdentity({...latest,url:'https://example.com/'})).toThrow(/metadata/)
})

test('reject untrusted algorithms, malformed public keys and embedded signing material',()=>{
  for(const change of [{alg:'ES256'},{pub:first.publicKeyJwk.pub+'='},{priv:'secret'},{kty:'EC'}]){
    const malformed={...first,publicKeyJwk:{...first.publicKeyJwk,...change}}
    const row=entry(malformed as typeof first,1,null)
    expect(()=>verifyIdentity(snapshot(row))).toThrow(/public key/)
  }
  const proof=root.proof.split('.')
  expect(()=>verifyIdentity(snapshot({...root,proof:encode({alg:'ES256',kid:first.kid,typ:'web5-identity+jws'})+'.'+proof.slice(1).join('.')}))).toThrow(/statement/)
})
