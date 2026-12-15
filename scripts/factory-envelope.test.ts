import { expect, test } from 'bun:test'
import { p256 } from '@noble/curves/p256'
import { open, seal } from './factory-envelope.ts'

function key() {
  const secret = p256.utils.randomPrivateKey()
  return {
    sk: Buffer.from(secret).toString('hex'),
    pk: Buffer.from(p256.getPublicKey(secret, true)).toString('hex')
  }
}
const writer = key(), reader = key(), other = key()
const purpose = 'release/42/rebuild/1'
const body = { source: 'private context 🔑', bytes: 850 }
const box = seal(writer.sk, reader.pk, purpose, body)

test('workloads share authenticated, randomized context in both directions', () => {
  expect(open(reader.sk, writer.pk, purpose, box)).toEqual(body)
  expect(seal(writer.sk, reader.pk, purpose, body)).not.toBe(box)
  const reply = seal(reader.sk, writer.pk, purpose, false)
  expect(open(writer.sk, reader.pk, purpose, reply)).toBe(false)
})

test('substitution, reflection, task confusion and self-delivery fail', () => {
  expect(() => open(reader.sk, other.pk, purpose, box)).toThrow()
  expect(() => open(other.sk, writer.pk, purpose, box)).toThrow()
  expect(() => open(writer.sk, reader.pk, purpose, box)).toThrow()
  expect(() => open(reader.sk, writer.pk, purpose + '2', box)).toThrow()
  expect(() => seal(reader.sk, reader.pk, purpose, body)).toThrow()
  expect(() => seal(reader.sk, writer.pk, '', body)).toThrow()
  expect(() => seal(reader.sk, '02' + 'ff'.repeat(32), purpose, body)).toThrow()
})

test('tampering anywhere in the envelope, truncation and alternate encoding fail', () => {
  const raw = Buffer.from(box, 'base64url')
  for (let i = 0; i < raw.length; i++) {
    const corrupt = Buffer.from(raw)
    corrupt[i] ^= 1
    expect(() => open(reader.sk, writer.pk, purpose, corrupt.toString('base64url'))).toThrow()
  }
  for (const invalid of ['', box.slice(0, -2), box + '=']) {
    expect(() => open(reader.sk, writer.pk, purpose, invalid)).toThrow()
  }
})
