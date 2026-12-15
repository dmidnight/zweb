import {expect,test} from 'bun:test'
import {fingerprint,type RecordItem} from '../../../packages/dwn/index.ts'
import {create,rotate} from '../../../packages/identity/index.ts'
import {hash} from '../../../packages/kernel/index.ts'
import {admin,advance,deviceKey,genesis} from '../../../packages/wallet/authority.ts'
import {fixtureSigner} from '../../../scripts/fixture-signature.ts'
import {checkHistory,metadata,recoverWithdrawal,withdrawal} from './replica-ledger'

const signer=fixtureSigner()
const publicKeyJwk={kty:'AKP',alg:'ML-DSA-65',pub:signer.publicKey} as const
const service={origin:'https://store.example',pin:fingerprint(publicKeyJwk)}
const did='did:example:test'
const time=(n:number)=>new Date(n*1000).toISOString()
function row(n:number,seq=n,deleted=false):RecordItem {
  const item={id:hash(['record',n]),bytes:512,createdAt:time(n),seq,deleted}
  const body:RecordItem['receipt']['body']={
    ...item,account:did,origin:service.origin,profile:'zweb.storage/1',at:time(seq)
  }
  return {...item,receipt:{body,publicKeyJwk,signature:signer.sign(body)}}
}
const list=(...items:RecordItem[])=>({head:items.at(-1)?.seq??0,items})
const a=row(1),b=row(2),c=row(3),gone=row(1,3,true)

test('the replica cursor accepts empty, repeated, deleted and previously unseen tombstoned items',()=>{
  checkHistory(list())
  checkHistory(list(a),list())
  checkHistory(list(a,b),list(a,b))
  checkHistory(list(b,gone),list(a,b))
  checkHistory(list(b,gone))
  checkHistory(list(b,gone,row(4,5,true)),list(b,gone))
  checkHistory(list(b,gone,row(4,5,true)),list(a,b))
})

test('the replica cursor rejects missing and out-of-order entries even before the first sync',()=>{
  for(const next of [list(b),list(a,c),list(a,a),list(b,a),list(a,row(2,2,true)),
    list(a,row(2,4,true)),list(a,row(1,2)),{head:2,items:[a]},{head:1,items:[]}]){
    expect(()=>checkHistory(next)).toThrow(/history/)
  }
})

test('previous receipts cannot be rolled back, replaced, reused or resurrected',()=>{
  const prior=list(a,b)
  for(const next of [list(a),list(b,c),list(row(9,1),b),list(a,row(2,3)),list(a,b,row(1,3)),
    list(a,{...b,receipt:{...b.receipt,signature:'changed'}}),
    list(b,{...gone,bytes:gone.bytes-1}),list(b,{...gone,createdAt:time(3)})]){
    expect(()=>checkHistory(next,prior)).toThrow(/history/)
  }
  expect(()=>checkHistory(list(b,row(1,4)),list(b,gone))).toThrow(/history/)
  expect(()=>checkHistory(list(b,row(1,4,true)),list(b,gone))).toThrow(/history/)
  // A previously unseen write cannot appear behind an observed head.
  expect(()=>checkHistory(list(a,b,c),list(row(8,2,true)))).toThrow(/history/)
})

test('receipt cache keeps signed fields only and binds all rows to the DID and pinned service',()=>{
  const extra={...a,prefix:'prefix',ciphertext:'private',transfer:'proof',receipt:{...a.receipt,extra:true}}
  expect(metadata(did,service,list(extra,b))).toEqual(list(a,b))
  expect(()=>metadata('other',service,list(a))).toThrow()
  expect(()=>metadata(did,{...service,pin:hash('other')},list(a))).toThrow()
  expect(()=>metadata(did,{...service,origin:'https://other.example'},list(a))).toThrow()
  expect(()=>metadata(did,service,list(a,{...b,deleted:true}))).toThrow()
})

test('a retry can deliver only the verified last policy retiring the specified provider',()=>{
  const seed=(n:number)=>new Uint8Array(32).fill(n)
  const bundle=create(seed(1),seed(2))
  const did=bundle.did
  const wallet=genesis(bundle,seed(1),[admin(deviceKey(seed(3)))],[service])
  const retired=advance(wallet,seed(3),{services:[]})
  const newer=advance(retired,seed(3),{services:[]})
  const reference=withdrawal(did,service,retired)
  expect(reference).toEqual({service,epoch:1,seq:1,digest:hash(retired.events[1])})
  const rotated=genesis(rotate(bundle,seed(2),seed(4)),seed(2),[admin(deviceKey(seed(3)))])
  expect(recoverWithdrawal(did,reference,[newer])).toEqual({service,authority:retired})
  expect(recoverWithdrawal(did,reference,[rotated,newer])).toEqual({service,authority:retired})
  expect(recoverWithdrawal(did,reference,[rotated])).toEqual({service})
  expect(recoverWithdrawal(did,reference,[wallet])).toEqual({service})
  expect(recoverWithdrawal(did,{...reference,digest:hash('other')},[newer])).toEqual({service})
  expect(recoverWithdrawal(did,{...reference,seq:2},[newer])).toEqual({service})
  expect(()=>recoverWithdrawal(did,{...reference,service:{...service,pin:hash('other')}},[newer])).toThrow()
  expect(()=>withdrawal('other',service,retired)).toThrow()
  expect(()=>withdrawal(did,{...service,pin:hash('other')},retired)).toThrow()
  expect(()=>withdrawal(did,service,wallet)).toThrow()
  expect(()=>withdrawal(did,service,newer)).toThrow()
  retired.events[1].signature='invalid'
  expect(()=>withdrawal(did,service,retired)).toThrow()
  expect(()=>recoverWithdrawal(did,{...reference,digest:hash(retired.events[1])},[retired])).toThrow()
})
