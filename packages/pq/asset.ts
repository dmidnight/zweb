import {readFileSync} from 'node:fs'
// Bun folds this macro into browser bundles, leaving the Rust build as the single
// source of truth for both the sync verifier and isolated wallet workers.
export function wasmBytes() {
  return readFileSync(new URL('../../apps/console/public/assets/device_signature_bg.wasm', import.meta.url)).toString('base64')
}
