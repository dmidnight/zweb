export interface KemApi {
  kem_public(seed:Uint8Array):Uint8Array<ArrayBuffer>|undefined
  kem_valid(recipient:Uint8Array):boolean
  kem_encapsulate(recipient:Uint8Array,coins:Uint8Array):Uint8Array<ArrayBuffer>|undefined
  kem_decapsulate(seed:Uint8Array,ciphertext:Uint8Array):Uint8Array<ArrayBuffer>|undefined
}
export function instantiate(module:WebAssembly.Module):{memory:WebAssembly.Memory,api:KemApi}
