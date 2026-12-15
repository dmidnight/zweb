#!/usr/bin/env bun
/**
 * Standalone local integrity verifier. Uses only Node's standard library and a
 * caller-provided file. It has no knowledge of the server or its key storage.
 */
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'


const MAX_BYTES = 64 * 1024 * 1024
const MAX_DEPTH = 128
const SHA256 = /^sha256:[a-f0-9]{64}$/
const object = (value:unknown):value is Record<string,unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
const text = (value:unknown):value is string => typeof value === 'string' && value.length > 0
const digest = (value:unknown) => text(value) && SHA256.test(value)

function requireCondition(ok:unknown, why:string):asserts ok {
  if (!ok) throw new Error(why)
}

// A native JSON.parse would silently discard earlier instances of a key.
// After syntax validation, walk tokens to reject duplicate decoded names,
// including escaped aliases, before taking any values as evidence.
export function parseExport(source:string):unknown {
  let data
  try {
    data = JSON.parse(source)
  } catch {
    throw new Error('Invalid JSON document')
  }
  const stack:(Set<string>|null)[] = []
  const tokens = /"(?:[^"\\]|\\.)*"|[{}\[\]]/g
  for (const match of source.matchAll(tokens)) {
    const token = match[0]
    if (token === '{' || token === '[') {
      requireCondition(stack.length < MAX_DEPTH, 'Nesting exceeds the verification limit')
      stack.push(token === '{' ? new Set() : null)
    } else if (token === '}' || token === ']') {
      stack.pop()
    } else if (stack.at(-1)) {
      let i = match.index + token.length
      while (' \t\r\n'.includes(source[i])) i++
      if (source[i] !== ':') continue
      const key = JSON.parse(token)
      requireCondition(!stack.at(-1)!.has(key), 'Duplicate JSON property')
      stack.at(-1)!.add(key)
    }
  }
  return data
}

function canonical(value:unknown, depth = 0):string {
  requireCondition(depth <= MAX_DEPTH, 'Excessive nesting')
  if (Array.isArray(value)) {
    return '[' + value.map(v => canonical(v, depth + 1)).join(',') + ']'
  }
  if (object(value)) {
    return '{' + Object.keys(value).sort().map(key =>
      canonical(key, depth + 1) + ':' + canonical(value[key], depth + 1)).join(',') + '}'
  }
  if (typeof value === 'string') requireCondition(value.isWellFormed(), 'Invalid Unicode')
  if (typeof value === 'number') {
    requireCondition(Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value)),
      'Invalid or unsafe number')
  }
  return JSON.stringify(value)
}

function hash(bytes:string) {
  return 'sha256:' + createHash('sha256').update(bytes).digest('hex')
}

function decode(value:unknown, size:number, label:string) {
  requireCondition(text(value) && value.length === Math.ceil(size * 4 / 3), 'Invalid ' + label)
  const raw = Buffer.from(value, 'base64url')
  requireCondition(raw.length === size && raw.toString('base64url') === value, 'Invalid ' + label)
  return raw
}

function checkSignature(key:import("node:crypto").KeyObject, bytes:string, encoded:unknown, label:string) {
  const signature = decode(encoded, 64, label)
  requireCondition(verifySignature('sha256', Buffer.from(bytes),
    { key, dsaEncoding: 'ieee-p1363' }, signature), 'Invalid ' + label)
}

export function verifyExport(data:unknown, { fingerprint, head }:{fingerprint?:string,head?:string} = {}) {
  requireCondition(object(data) && data.profile === 'web5-local/1', 'Unsupported export profile')
  requireCondition(Object.keys(data).every(k => ['profile','realm','publicKey','events','state','head','seal','keyHistory','witness'].includes(k)),
    'Unknown unsigned export field')
  requireCondition(text(data.realm), 'Missing realm')
  const jwk = data.publicKey
  requireCondition(object(jwk) && jwk.kty === 'EC' && jwk.crv === 'P-256' && !Object.hasOwn(jwk, 'd'),
    'Expected a public P-256 key')
  decode(jwk.x, 32, 'public key coordinate')
  decode(jwk.y, 32, 'public key coordinate')
  const keyFingerprint = hash(canonical(jwk))
  if (fingerprint !== undefined)
    requireCondition(fingerprint === keyFingerprint, 'Signer differs from trusted fingerprint')
  let key = createPublicKey({ key: jwk, format: 'jwk' })
  const chain = new Map([[keyFingerprint,key]])
  if (data.keyHistory !== undefined) {
    const history=data.keyHistory
    requireCondition(Array.isArray(history) && history[0]?.kid===keyFingerprint &&
      hash(canonical(history[0].publicKey))===keyFingerprint, 'Invalid key history')
    let previousKid=keyFingerprint
    for (const {kid,publicKey,transition} of history.slice(1)) {
      requireCondition(publicKey.kty==='EC' && publicKey.crv==='P-256' && !Object.hasOwn(publicKey,'d')
        && hash(canonical(publicKey))===kid && !chain.has(kid),'Invalid rotation key')
      const cert=canonical({type:'web5.rotate.v1',purpose:'journal',previousKid,kid,publicKey})
      requireCondition(cert===canonical(transition.body),'Invalid transition')
      checkSignature(key,cert,transition.signature,'rotation signature')
      key=createPublicKey({key:publicKey,format:'jwk'})
      chain.set(kid,key)
      previousKid=kid
    }
  }
  const order=[...chain.keys()]
  let generation=0
  const events = data.events
  requireCondition(Array.isArray(events) && events.length > 0, 'Missing signed history')
  requireCondition(object(data.state), 'Missing state')
  let previous = null
  const ids = new Set<string>()
  for (const [index, entry] of events.entries()) {
    const seq = index + 1
    const label = 'Event ' + seq
    requireCondition(object(entry) && object(entry.body), label + ' missing body')
    requireCondition(Object.keys(entry).every(k=>['body','digest','signature'].includes(k)),
      label + ' unknown unsigned field')
    const body = entry.body
    requireCondition(body.realm === data.realm, label + ' realm mismatch')
    requireCondition(body.seq === seq, label + ' sequence mismatch')
    requireCondition(body.previous === previous, label + ' predecessor mismatch')
    requireCondition(text(body.id) && text(body.actor) && object(body.command) && digest(body.stateDigest),
      label + ' incomplete event')
    requireCondition(!ids.has(body.id), label + ' duplicate ID')
    ids.add(body.id)
    requireCondition(text(body.time) && Number.isFinite(Date.parse(body.time)) &&
      new Date(body.time).toISOString() === body.time, label + ' invalid timestamp')
    const bytes = canonical(body)
    previous = hash(bytes)
    requireCondition(entry.digest === previous, label + ' digest mismatch')
    requireCondition(body.signingKid===undefined || text(body.signingKid),'Invalid signing key')
    const next=order.indexOf(body.signingKid===undefined?keyFingerprint:String(body.signingKid))
    requireCondition(next>=generation,'Unexpected signing key')
    generation=next
    key=chain.get(order[generation])!
    checkSignature(key, bytes, entry.signature, label + ' signature')
  }
  requireCondition(generation===order.length-1,'Signer rollback')
  requireCondition(data.head === previous, 'Head does not match the signed chain')
  if (head !== undefined) requireCondition(head === previous, 'Head differs from expected checkpoint')
  requireCondition(events.at(-1).body.stateDigest === hash(canonical(data.state)),
    'State differs from final signed commitment')
  const summary = { profile: data.profile, realm: data.realm, head: previous, count: events.length }
  checkSignature(key, canonical(summary), data.seal, 'export seal')
  return {
    ...summary,
    integrity: 'verified',
    fingerprint: keyFingerprint,
    signer: fingerprint === undefined ? 'untrusted embedded key' : 'matches supplied fingerprint',
    checkpoint: head === undefined ? 'no external comparison' : 'matches supplied head',
    limitations: [
      'Optional witness signatures require the passkey verifier.',
      'Trust requires a separately obtained fingerprint. The file alone cannot exclude a replacement signer.',
      'A signed history can be stale. Compare against an independently retained head.',
      'Realm signatures do not prove individual consent, authorization, business-rule execution or external outcomes.'
    ]
  }
}

const usage = 'Usage: bun apps/verifier/index.ts export.json [sha256:<trusted-key-fingerprint>] [--head sha256:<expected-head>]'
function main(args:string[]) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage)
    return
  }
  const path = args.shift()
  const fingerprint = args[0] !== '--head' ? args.shift() : undefined
  const wantsHead = args[0] === '--head'
  const head = wantsHead ? args[1] : undefined
  if (!path || (fingerprint !== undefined && !digest(fingerprint)) ||
      (wantsHead ? args.length !== 2 || !digest(head) : args.length > 0)) {
    console.error(usage)
    return 3
  }
  let bytes
  try {
    const file = statSync(path)
    requireCondition(file.isFile() && file.size <= MAX_BYTES, 'Expected a regular file of at most 64 MiB')
    bytes = readFileSync(path)
    requireCondition(bytes.length <= MAX_BYTES, 'File too large')
  } catch (error) {
    console.error('Cannot read export:', String(error instanceof Error ? error.message : error))
    return 3
  }
  try {
    const data = parseExport(new TextDecoder('utf-8', {fatal:true}).decode(bytes))
    console.log(JSON.stringify(verifyExport(data,{fingerprint,head}),null,2))
    return 0
  } catch (error) {
    console.error('Verification failed:', String(error instanceof Error ? error.message : error))
    return 1
  }
}
if(import.meta.main)
  process.exitCode = main(process.argv.slice(2)) ?? 0
