// ML-KEM-768 with a fresh Rust instance for each operation. The caller owns
// its random 64-byte seed and must erase shared secrets after key derivation.
import {instantiate,type KemApi} from './zweb_kem.js'
import {wasmBytes} from './asset.ts' with {type:'macro'}

const keySize=1184,encapsulationSize=1088,secretSize=32
let compiled:WebAssembly.Module|undefined
function once<T>(operation:(api:KemApi)=>T):T {
  compiled??=new WebAssembly.Module(Uint8Array.from(atob(wasmBytes()),c=>c.charCodeAt(0)))
  const {memory,api}=instantiate(compiled)
  try{return operation(api)}finally{new Uint8Array(memory.buffer).fill(0)}
}
function sized(bytes:Uint8Array,n:number) {
  return bytes instanceof Uint8Array && bytes.byteLength===n
}
function checked(result:Uint8Array<ArrayBuffer>|undefined,n:number) {
  if(result?.length!==n)throw Error('Invalid ML-KEM-768 input.')
  return result
}
export function pub(seed:Uint8Array) {
  if(!sized(seed,64))throw Error('Invalid ML-KEM-768 seed.')
  return checked(once(api=>api.kem_public(seed)),keySize)
}
export function valid(recipient:Uint8Array):boolean {
  return sized(recipient,keySize)&&once(api=>api.kem_valid(recipient))
}
export function encapsulate(recipient:Uint8Array) {
  if(!sized(recipient,keySize))throw Error('Invalid ML-KEM-768 public key.')
  const coins=crypto.getRandomValues(new Uint8Array(32))
  let result:Uint8Array<ArrayBuffer>|undefined
  try {
    result=checked(once(api=>api.kem_encapsulate(recipient,coins)),encapsulationSize+secretSize)
    // Separate buffers prevent ciphertext serialization from exposing the secret.
    return {ciphertext:result.slice(0,encapsulationSize),shared:result.slice(encapsulationSize)}
  }finally{
    coins.fill(0)
    result?.fill(0)
  }
}
// Correctly sized modified ciphertexts produce an independent implicit-rejection
// secret. The application must authenticate the payload before using plaintext.
export function decapsulate(seed:Uint8Array,ciphertext:Uint8Array) {
  if(!sized(seed,64)||!sized(ciphertext,encapsulationSize))throw Error('Invalid ML-KEM-768 inputs.')
  return checked(once(api=>api.kem_decapsulate(seed,ciphertext)),secretSize)
}
