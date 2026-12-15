// Local-only file formats. Decryption authenticates bytes, not their source,
// currency or authority. The caller must validate the application payload.
const archiveProfile = 'zweb.wallet-archive/1'
const shareProfile = 'zweb.wallet-part/1'
const storageProfile = 'zweb.storage-key/1'
const maxPayload = 2 * 1024 * 1024
const encoder = new TextEncoder()
const indices = [1, 2, 3] as const
type Index = typeof indices[number]
export type Archive = {
  profile: typeof archiveProfile
  id: string
  iv: string
  ciphertext: string
}
export type Part = {
  profile: typeof shareProfile
  id: string
  index: Index
  pieces: [string, string]
}

function check(valid: unknown): asserts valid {
  if (!valid) throw Error('Invalid file or recovery material.')
}

function fields(input: unknown, keys: string[]): asserts input is Record<string,unknown> {
  check(input && typeof input === 'object' && !Array.isArray(input) &&
    Object.keys(input).length === keys.length && keys.every(k => Object.hasOwn(input,k)))
}

function random(size: number) {
  return crypto.getRandomValues(new Uint8Array(size))
}

function encode(bytes: Uint8Array) {
  let text = ''
  for (let i = 0; i < bytes.length; i += 8192) {
    text += String.fromCharCode(...bytes.subarray(i,i+8192))
  }
  return btoa(text).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}

function decode(value: unknown, min: number, max = min) {
  check(typeof value === 'string' && value.length >= Math.ceil(min*4/3) &&
    value.length <= Math.ceil(max*4/3) && value.length % 4 !== 1 && !/[^A-Za-z0-9_-]/.test(value))
  const binary = atob(value.replaceAll('-','+').replaceAll('_','/'))
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  check(encode(bytes) === value)
  return bytes
}

function aad(profile:string, scope:string) {
  return encoder.encode(JSON.stringify([profile,scope]))
}

// Every part holds two independent pads. Any pair has all three pads and
// can reconstruct the AES key, so never keep a quorum in one location.
function split(key: Uint8Array, id: string): Part[] {
  const pads = [random(32),random(32),new Uint8Array(32)]
  try {
    for (let i = 0; i < key.length; i++) pads[2][i] = key[i] ^ pads[0][i] ^ pads[1][i]
    const pieces = pads.map(encode)
    return indices.map(index => ({
      profile: shareProfile, id, index, pieces: [pieces[index-1],pieces[index%3]]
    }))
  } finally {
    for (const pad of pads) pad.fill(0)
  }
}

function combine(id: string, shares: unknown[]) {
  check(Array.isArray(shares) && shares.length === 2)
  const pads: Uint8Array[] = []
  const seen = new Set<number>()
  try {
    for (const share of shares) {
      fields(share,['profile','id','index','pieces'])
      const {index,pieces} = share
      check(share.profile === shareProfile && share.id === id &&
        (index === 1 || index === 2 || index === 3) && !seen.has(index) &&
        Array.isArray(pieces) && pieces.length === 2)
      seen.add(index)
      for (let j = 0; j < 2; j++) {
        const slot = (index - 1 + j) % 3
        const part = decode(pieces[j],32)
        if (!pads[slot]) pads[slot] = part
        else {
          let difference = 0
          for (let i = 0; i < 32; i++) difference |= pads[slot][i] ^ part[i]
          part.fill(0)
          check(difference === 0)
        }
      }
    }
    const key = new Uint8Array(32)
    for (let i = 0; i < 32; i++) key[i] = pads[0][i] ^ pads[1][i] ^ pads[2][i]
    return key
  } finally {
    for (const pad of pads) pad?.fill(0)
  }
}

export async function seal(payload: unknown): Promise<{archive:Archive,shares:Part[]}> {
  const serialized = JSON.stringify(payload)
  check(typeof serialized === 'string' && serialized.length <= maxPayload)
  const bytes = encoder.encode(serialized)
  const raw = random(32)
  try {
    check(bytes.length <= maxPayload)
    const id = encode(random(16))
    const iv = random(12)
    const key = await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt'])
    const encrypted = await crypto.subtle.encrypt({
      name:'AES-GCM', iv, additionalData:aad(archiveProfile,id)
    },key,bytes)
    const archive:Archive = {profile:archiveProfile,id,iv:encode(iv),ciphertext:encode(new Uint8Array(encrypted))}
    return {archive,shares:split(raw,id)}
  } finally {
    raw.fill(0)
    bytes.fill(0)
  }
}

export async function open(archive: unknown, shares: unknown[]): Promise<unknown> {
  fields(archive,['profile','id','iv','ciphertext'])
  const {id,profile} = archive
  check(profile === archiveProfile && typeof id === 'string')
  decode(id,16)
  const iv = decode(archive.iv,12)
  const encrypted = decode(archive.ciphertext,17,maxPayload+16)
  const raw = combine(id,shares)
  try {
    const key = await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt'])
    const bytes = new Uint8Array(await crypto.subtle.decrypt({
      name:'AES-GCM',iv,additionalData:aad(profile,id)
    },key,encrypted))
    try {
      return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
    } finally { bytes.fill(0) }
  } catch { throw Error('Unable to open this wallet archive.') }
  finally { raw.fill(0) }
}

export function newStorageSecret(): string {
  const secret = random(32)
  try { return encode(secret) }
  finally { secret.fill(0) }
}

// The storage file wraps only the daily storage key. Its profile fixes the
// algorithm and iteration count, so no untrusted KDF settings are accepted.
async function wrappingKey(phrase:string,salt:Uint8Array<ArrayBuffer>,usage:'encrypt'|'decrypt') {
  if (typeof phrase !== 'string' || !phrase.isWellFormed() || Array.from(phrase.trim()).length < 14) {
    throw Error('Use a passphrase of at least 14 characters.')
  }
  const bytes = encoder.encode(phrase)
  try {
    const input = await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey'])
    return await crypto.subtle.deriveKey(
      {name:'PBKDF2',hash:'SHA-256',iterations:600000,salt},input,
      {name:'AES-GCM',length:256},false,[usage])
  } finally { bytes.fill(0) }
}

export async function lockStorage(wallet:string,secret:string,phrase:string): Promise<unknown> {
  check(typeof wallet === 'string' && wallet.trim().length && wallet.isWellFormed())
  const salt = random(16)
  const iv = random(12)
  const raw = decode(secret,32)
  try {
    const key = await wrappingKey(phrase,salt,'encrypt')
    const encrypted = await crypto.subtle.encrypt({
      name:'AES-GCM',iv,additionalData:aad(storageProfile,wallet)
    },key,raw)
    return {profile:storageProfile,salt:encode(salt),iv:encode(iv),ciphertext:encode(new Uint8Array(encrypted))}
  } finally { raw.fill(0) }
}

export async function unlockStorage(wallet:string,file:unknown,phrase:string): Promise<string> {
  check(typeof wallet === 'string' && wallet.trim().length && wallet.isWellFormed())
  fields(file,['profile','salt','iv','ciphertext'])
  check(file.profile === storageProfile)
  const salt = decode(file.salt,16)
  const iv = decode(file.iv,12)
  const encrypted = decode(file.ciphertext,48)
  const key = await wrappingKey(phrase,salt,'decrypt')
  const bytes = new Uint8Array(await crypto.subtle.decrypt({
    name:'AES-GCM',iv,additionalData:aad(storageProfile,wallet)
  },key,encrypted).catch(() => { throw Error('Check the wallet, storage key file and passphrase.') }))
  try { return encode(bytes) }
  finally { bytes.fill(0) }
}
