import { randomBytes } from 'node:crypto'
import { bytes } from '../packages/kernel/index.ts'
import { jwk, sign, verifyJwk } from '../packages/pq/index.ts'

// Exercise the wallet's Rust ML-DSA implementation in disposable Bun clients.
class FixtureSigner {
  readonly #secret: Uint8Array
  readonly publicKey: string
  constructor(input: Uint8Array) {
    this.#secret = new Uint8Array(input)
    this.publicKey = jwk(this.#secret).pub
  }
  get seed() { return Buffer.from(this.#secret).toString('base64url') }
  sign(value: unknown) {
    return Buffer.from(sign(this.#secret, bytes(value))).toString('base64url')
  }
}

export function fixtureSigner(input: Uint8Array = randomBytes(32)) {
  return new FixtureSigner(input)
}

export function verifyFixtureSignature(publicKey: string, value: unknown, signature: string) {
  return verifyJwk({ kty: 'AKP', alg: 'ML-DSA-65', pub: publicKey }, bytes(value), signature)
}
