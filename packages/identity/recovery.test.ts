import {test,expect} from 'bun:test'
import {create,rotate,verify} from './index.ts'
import {recover,split} from './recovery.ts'

function fixture(){
  // Deterministic public test vectors only.
  const current=new Uint8Array(32).fill(1)
  const next=new Uint8Array(32).fill(2)
  const future=new Uint8Array(32).fill(3)
  const bundle=create(current,next)
  const shares=split(bundle,next)
  return {bundle,next,future,shares}
}

test('any pair or full recovery kit recovers the committed successor and can rotate',()=>{
  const {bundle,next,future,shares}=fixture()
  expect(shares.map(s=>s.index)).toEqual([1,2,3])
  for(const group of [[0,1],[2,0],[2,1],[2,1,0]]){
    const files=group.map(i=>JSON.parse(JSON.stringify(shares[i])))
    const recovered=recover(bundle,files)
    expect(recovered).toEqual(next)
    const updated=rotate(bundle,recovered,future)
    recovered.fill(0)
    expect(verify(updated).did).toBe(bundle.did)
    expect(verify(updated).version).toBe(2)
    expect(()=>recover(updated,files)).toThrow()
    expect(recover(updated,split(updated,future).slice(1))).toEqual(future)
  }
})

test('reject wrong successor, mixed kits, insufficient quorum and unrelated identities',()=>{
  const {bundle,next,future,shares:[a,b,c]}=fixture()
  const other=split(bundle,next)
  const second=create(future,next)
  const different=split(second,next)
  expect(()=>split(bundle,future)).toThrow()
  expect(()=>split(bundle,next.slice(1))).toThrow()
  for(const group of [[],[a],[a,a],[a,b,b],[a,b,c,a],[a,other[1]],[different[0],different[1]],[a,different[1]]]){
    expect(()=>recover(bundle,group)).toThrow()
  }
})

test('reject tampering with either piece, malformed encodings, labels and extra fields',()=>{
  const {bundle,shares:[a,b,c]}=fixture()
  const [left,right]=a.pieces
  const flip=(text:string)=>(text[0]==='A'?'B':'A')+text.slice(1)
  for(const invalid of [
    null,{},1,'bad',{...a,seed:''},{...a,head:b.did},{...a,did:b.head},
    {...a,next:a.head},{...a,index:'1'},{...a,version:2},{...a,profile:'bad'},
    ...[[flip(left),right],[left,flip(right)],[left.slice(0,-1)+'B',right],
      [left+'=',right],[null,right],['+'.repeat(43),right],[left],[right,left,left]]
      .map(pieces=>({...a,pieces}))
  ]){
    expect(()=>recover(bundle,[invalid,b])).toThrow()
    expect(()=>recover(bundle,[b,c,invalid])).toThrow()
  }
})
