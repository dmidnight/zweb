import { createCipheriv, createDecipheriv, createECDH, hkdfSync, randomBytes } from 'node:crypto'

const version = 'zweb.factory.context.v1'
const saltSize = 32, nonceSize = 12, tagSize = 16

// Both participants can derive the shared secret. The signed workload receipt
// must independently bind the envelope digest and a unique task/attempt ID.
function derive(secret: string, peer: string, purpose: string, salt: Buffer, sending: boolean) {
  if (!/^[0-9a-f]{64}$/i.test(secret) || !/^0[23][0-9a-f]{64}$/i.test(peer)) {
    throw Error('Invalid factory key encoding')
  }
  if (typeof purpose !== 'string' || !purpose.trim()) throw Error('Missing factory context')
  const pair = createECDH('prime256v1')
  pair.setPrivateKey(Buffer.from(secret, 'hex'))
  const own = pair.getPublicKey('hex', 'compressed')
  peer = peer.toLowerCase()
  if (own === peer) throw Error('Distinct workloads required')
  const [sender, recipient] = sending ? [own, peer] : [peer, own]
  const aad = Buffer.from(JSON.stringify([version, sender, recipient, purpose]))
  const shared = pair.computeSecret(Buffer.from(peer, 'hex'))
  try {
    return { key: Buffer.from(hkdfSync('sha256', shared, salt, aad, 32)), aad }
  } finally {
    shared.fill(0)
  }
}

export function seal(ownSecret: string, peerPublic: string, purpose: string, body: unknown): string {
  const payload = JSON.stringify(body)
  if (payload === undefined) throw Error('Missing factory payload')
  const salt = randomBytes(saltSize), nonce = randomBytes(nonceSize)
  const { key, aad } = derive(ownSecret, peerPublic, purpose, salt, true)
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(aad)
    return Buffer.concat([salt, nonce, cipher.update(payload, 'utf8'), cipher.final(), cipher.getAuthTag()]).toString('base64url')
  } finally {
    key.fill(0)
  }
}

export function open(ownSecret: string, peerPublic: string, purpose: string, envelope: string): unknown {
  const bytes = Buffer.from(envelope, 'base64url')
  if (bytes.length <= saltSize + nonceSize + tagSize || bytes.toString('base64url') !== envelope) {
    throw Error('Invalid factory envelope')
  }
  const salt = bytes.subarray(0, saltSize)
  const nonce = bytes.subarray(saltSize, saltSize + nonceSize)
  const { key, aad } = derive(ownSecret, peerPublic, purpose, salt, false)
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, {authTagLength: tagSize})
    decipher.setAAD(aad)
    decipher.setAuthTag(bytes.subarray(-tagSize))
    const body = Buffer.concat([decipher.update(bytes.subarray(saltSize + nonceSize, -tagSize)), decipher.final()])
    return JSON.parse(body.toString('utf8'))
  } finally {
    key.fill(0)
  }
}
