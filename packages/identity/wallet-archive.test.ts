import {test,expect} from 'bun:test'
import {seal,open,newStorageSecret,lockStorage,unlockStorage} from './wallet-archive.ts'

const payload={wallet:'a-private-identifier',text:'Unicode 🪻',secret:newStorageSecret()}
const phrase='unique storage phrase 🔐'
const flip=(s:string)=>(s[0]==='A'?'B':'A')+s.slice(1)

test('every pair restores a serialized archive, randomized per backup', async()=>{
  const first=await seal(payload)
  const second=await seal(payload)
  expect(first.archive.id).not.toEqual(second.archive.id)
  expect(first.archive.ciphertext).not.toEqual(second.archive.ciphertext)
  expect(JSON.stringify(first)).not.toContain(payload.wallet)
  expect(JSON.stringify(first)).not.toContain(payload.secret)
  const {archive,shares}=JSON.parse(JSON.stringify(first))
  for(const order of [[0,1],[2,0],[1,2],[1,0]]){
    expect(await open(archive,order.map(i=>shares[i]))).toEqual(payload)
  }
})

test('require exactly two distinct intact parts and authenticated matching backup', async()=>{
  const {archive,shares:[a,b,c]}=await seal(payload)
  const other=await seal(payload)
  const [left,right]=a.pieces
  for(const group of [[],[a],[a,a],[a,b,c],[a,other.shares[1]],[a,{...other.shares[1],id:archive.id}]]){
    await expect(open(archive,group)).rejects.toThrow()
  }
  for(const bad of [null,{...a,extra:1},{...a,profile:'unknown'},{...a,index:'1'},
    { ...a,pieces:[flip(left),right]},{...a,pieces:[left,flip(right)]},
    {...a,pieces:[left+'=',right]},{...a,pieces:[left]},{...a,pieces:[left,right,right]}]){
    await expect(open(archive,[bad,b])).rejects.toThrow()
  }
  for(const bad of [null,{...archive,id:''},{...archive,profile:'wrong'},{...archive,extra:null},
    {...archive,iv:flip(archive.iv)},{...archive,ciphertext:flip(archive.ciphertext)}]){
    await expect(open(bad,[a,c])).rejects.toThrow()
  }
  const id=other.archive.id
  await expect(open({...archive,id},[{...a,id},{...c,id}])).rejects.toThrow()
})

test('archive size ceiling applies to serialized UTF-8 bytes',async()=>{
  const boundary='x'.repeat(2*1024*1024-2)
  const {archive,shares}=await seal(boundary)
  expect(await open(archive,shares.slice(1))).toEqual(boundary)
  await expect(seal(boundary+'x')).rejects.toThrow()
  await expect(seal('🪻'.repeat(524288))).rejects.toThrow()
  await expect(seal(undefined)).rejects.toThrow()
})

test('daily key wrapper binds wallet and password without disclosing wallet or key',async()=>{
  const {wallet,secret}=payload
  expect(newStorageSecret()).not.toEqual(secret)
  const file=JSON.parse(JSON.stringify(await lockStorage(wallet,secret,phrase)))
  expect(JSON.stringify(file)).not.toContain(wallet)
  expect(JSON.stringify(file)).not.toContain(secret)
  expect(await unlockStorage(wallet,file,phrase)).toEqual(secret)
  await expect(lockStorage(wallet,'a',phrase)).rejects.toThrow()
  await expect(lockStorage(wallet,secret,'weak')).rejects.toThrow()
  await expect(unlockStorage('someone else',file,phrase)).rejects.toThrow()
  await expect(unlockStorage(wallet,file,phrase+'!')).rejects.toThrow()
  for(const patch of [{profile:'wrong'},{iterations:1},{salt:''},{iv:flip(file.iv)},
    {ciphertext:flip(file.ciphertext)}]){
    await expect(unlockStorage(wallet,{...file,...patch},phrase)).rejects.toThrow()
  }
})
