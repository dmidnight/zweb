// Replicated additive sharing over XOR. For a fixed seed, any two of the
// three pieces are independent uniform strings. Each file holds two pieces.
// Keep the files on separate devices. A quorum reconstructs the private seed,
// so this is a recovery backup, not a distributed signing protocol.
import {commitment, verify, type Bundle} from './index.ts'

const profile = 'zweb.solo.recovery/1'
const indices = [1, 2, 3] as const
const pairs = {1:[0,1], 2:[1,2], 3:[2,0]} as const

export type Share = {
  profile: typeof profile
  did: string
  head: string
  version: number
  next: string
  index: typeof indices[number]
  pieces: [string,string]
}

function check(value:unknown): asserts value {
  if(!value) throw Error('Invalid recovery material. Use distinct shares from the same recovery kit for this identity version.')
}

function encode(bytes:Uint8Array):string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}

function decode(encoded:unknown):Uint8Array {
  check(typeof encoded==='string' && encoded.length===43 && /^[a-zA-Z0-9_-]+$/.test(encoded))
  const bytes=Uint8Array.from(atob(encoded.replaceAll('-','+').replaceAll('_','/')+'='), c=>c.charCodeAt(0))
  if(encode(bytes)!==encoded){
    bytes.fill(0)
    check(false)
  }
  return bytes
}

function xor(a:Uint8Array,b:Uint8Array,c:Uint8Array){
  const result=new Uint8Array(32)
  for(let i=0;i<32;i++)result[i]=a[i]^b[i]^c[i]
  return result
}

export function split(bundle:Bundle,seed:Uint8Array):Share[]{
  const {did,head,version,next}=verify(bundle)
  check(seed instanceof Uint8Array && seed.length===32 && commitment(seed)===next)
  const masks=crypto.getRandomValues(new Uint8Array(64))
  const a=masks.subarray(0,32), b=masks.subarray(32)
  const c=xor(seed,a,b)
  try {
    const parts=[a,b,c].map(encode)
    return indices.map(index=>{
      const [left,right]=pairs[index]
      return {profile,did,head,version,next,index,pieces:[parts[left],parts[right]]}
    })
  }finally{
    masks.fill(0)
    c.fill(0)
  }
}

function validate(value:unknown,state:ReturnType<typeof verify>):asserts value is Share {
  check(value && typeof value==='object' && !Array.isArray(value))
  const row=value as Record<string,unknown>
  check(Object.keys(row).length===7 &&
    ['did','head','index','next','pieces','profile','version'].every(k=>Object.hasOwn(row,k)) &&
    row.profile===profile && row.did===state.did && row.head===state.head &&
    row.version===state.version && row.next===state.next &&
    (row.index===1 || row.index===2 || row.index===3) &&
    Array.isArray(row.pieces) && row.pieces.length===2)
}

// The caller must wipe the returned seed as soon as signing finishes.
export function recover(bundle:Bundle,shares:unknown[]):Uint8Array {
  check(Array.isArray(shares) && (shares.length===2 || shares.length===3))
  const state=verify(bundle)
  const seen=new Set<number>()
  const parts:Uint8Array[]=[]
  try {
    for(const share of shares){
      validate(share,state)
      check(!seen.has(share.index))
      seen.add(share.index)
      for(const [offset,slot] of pairs[share.index].entries()){
        const piece=decode(share.pieces[offset])
        if(!parts[slot]){
          parts[slot]=piece
          continue
        }
        // Every pair of shares overlaps. Reject files from different splits
        // of the same successor before checking its public commitment.
        let difference=0
        for(let i=0;i<32;i++)difference|=piece[i]^parts[slot][i]
        piece.fill(0)
        check(difference===0)
      }
    }
    const seed=xor(parts[0],parts[1],parts[2])
    try {
      check(commitment(seed)===state.next)
      return seed
    }catch(error){
      seed.fill(0)
      throw error
    }
  }finally{
    for(const part of parts)part?.fill(0)
  }
}
