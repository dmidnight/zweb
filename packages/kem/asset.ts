import {readFileSync} from 'node:fs'

// Bun embeds this at build time so the same code works in a worker bundle.
export function wasmBytes(){
  return readFileSync(new URL('./zweb_kem_bg.wasm',import.meta.url)).toString('base64')
}
