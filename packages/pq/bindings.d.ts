declare module '*/assets/device_signature.js' {
  export function initSync(config:{module:BufferSource}):WebAssembly.Exports
  export function device_public(seed:Uint8Array):Uint8Array<ArrayBuffer>|undefined
  export function sign_device(seed:Uint8Array,message:Uint8Array):Uint8Array<ArrayBuffer>|undefined
  export function verify_device(key:Uint8Array,message:Uint8Array,signature:Uint8Array):boolean
}
