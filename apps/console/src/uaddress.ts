import {blake2b} from '@noble/hashes/blake2.js'
import {pallas} from '@noble/curves/misc.js'

// https://zips.z.cash/zip-0316, restricted to one Orchard receiver and
// canonical lowercase mainnet strings. The order pins the literal address.
const alphabet='qpzry9x8gf2tvdw0s3jn54khce6mua7l'
const generators=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3]
function decode(address: unknown){
  if(typeof address!=='string'||address.length!==106||!address.startsWith('u1'))return
  const data=new Uint8Array(61)
  let checksum=1,bits=0,carry=0,offset=0
  function step(word: number){
    const high=checksum>>>25
    checksum=((checksum&0x1ffffff)<<5)^word
    for(let j=0;j<5;j++)if(high&(1<<j))checksum^=generators[j]
  }
  // Bech32m HRP expansion for "u".
  step(3)
  step(0)
  step(21)
  for(let i=2;i<address.length;i++){
    const word=alphabet.indexOf(address[i])
    if(word<0)return
    step(word)
    if(i>=address.length-6)continue
    carry=(carry<<5)|word
    bits+=5
    if(bits>=8){
      bits-=8
      data[offset++]=carry>>>bits
    }
  }
  if(checksum===0x2bc830a3&&offset===61&&bits===2&&(carry&3)===0)return data
}

// Fixed 61 bytes means a 30-byte H output and only one G block.
function xorRound(target: Uint8Array,input: Uint8Array,kind: 'H'|'G',round: number,length: number){
  const personalization=new Uint8Array(16)
  personalization.set(new TextEncoder().encode('UA_F4Jumble_'+kind))
  personalization[13]=round
  const mask=blake2b(input,{personalization,dkLen:length})
  for(let i=0;i<target.length;i++)target[i]^=mask[i]
}
export function validAddress(address: unknown): address is string{
  const raw=decode(address)
  if(!raw)return false
  const left=raw.subarray(0,30),right=raw.subarray(30)
  for(const round of [1,0]){
    xorRound(left,right,'H',round,30)
    xorRound(right,left,'G',round,64)
  }
  if(raw[0]!==3||raw[1]!==43||raw[45]!==117||raw.subarray(46).some(Boolean))return false
  // After 11 diversifier bytes, pk_d is a compressed nonidentity Pallas
  // point. Translate little-endian x and its top sign bit to SEC1.
  const pk=raw.slice(13,45).reverse()
  const sec=new Uint8Array(33)
  sec[0]=2+(pk[0]>>>7)
  pk[0]&=127
  sec.set(pk,1)
  try{return !pallas.Point.fromBytes(sec).is0()}catch{return false}
}
