import {test, expect} from 'bun:test'
import {createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto'
import {registerPasskey, verifyPasskey} from './local-passkey'

const origin = 'https://wallet.example'
const hash = (input: string | Uint8Array) => createHash('sha256').update(input).digest()
const bytes = (value: BufferSource) => Buffer.from(ArrayBuffer.isView(value)
  ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value))
const raw = (value: Uint8Array) => Uint8Array.from(value).buffer

// Sign every assertion with an independent implementation. Invalid scopes,
// flags and counters must fail even when the signature is genuine.
function device() {
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
  const spki = publicKey.export({type: 'spki', format: 'der'})
  const id = randomBytes(32)
  const secret = randomBytes(32)
  const cose = Buffer.concat([Buffer.from('a5010203262001215820', 'hex'), spki.subarray(-64, -32),
    Buffer.from('225820', 'hex'), spki.subarray(-32)])
  let handle: Buffer
  const state = {
    challenge: [] as string[], salts: [] as Buffer[], client: {} as Record<string, unknown>,
    rp: 'wallet.example', flags: 5, count: 0, prf: true, output: raw(secret) as ArrayBuffer | undefined,
    mismatchedAttestedId: false, resident: true, algorithm: -7,
    wrongHandle: false, omitHandle: false, wrongId: false, otherSigner: false, invalidDer: false,
    replay: false, attachment: 'platform'
  }
  function clientData(type: string, challenge: BufferSource) {
    const encoded = bytes(challenge).toString('base64url')
    state.challenge.push(encoded)
    return raw(Buffer.from(JSON.stringify({type, challenge: encoded, origin, crossOrigin: false, ...state.client})))
  }
  function data(create: boolean) {
    const header = Buffer.alloc(37)
    hash(state.rp).copy(header)
    header[32] = state.flags | (create ? 0x40 : 0)
    header.writeUInt32BE(state.count, 33)
    if (!create) return raw(header)
    const attested = Buffer.alloc(18)
    attested.writeUInt16BE(id.length, 16)
    return raw(Buffer.concat([header, attested, state.mismatchedAttestedId ? randomBytes(32) : id, cose]))
  }
  class Attestation {
    constructor(readonly clientDataJSON: ArrayBuffer) {}
    getAuthenticatorData() { return data(true) }
    getPublicKey() { return raw(spki) }
    getPublicKeyAlgorithm() { return state.algorithm }
  }
  class Assertion {
    authenticatorData = data(false)
    userHandle = state.omitHandle ? null : raw(state.wrongHandle ? randomBytes(32) : handle)
    signature: ArrayBuffer
    constructor(readonly clientDataJSON: ArrayBuffer) {
      const signed = Buffer.concat([bytes(this.authenticatorData), hash(bytes(clientDataJSON))])
      const key = state.otherSigner ? generateKeyPairSync('ec', {namedCurve: 'P-256'}).privateKey : privateKey
      const sig = sign('sha256', signed, key)
      this.signature = raw(state.invalidDer ? Buffer.concat([sig, Buffer.from([0])]) : sig)
    }
  }
  class Credential {
    type = 'public-key'
    authenticatorAttachment = state.attachment
    rawId = raw(state.wrongId ? randomBytes(32) : id)
    id = bytes(this.rawId).toString('base64url')
    constructor(readonly response: Assertion | Attestation) {}
    getClientExtensionResults() {
      return this.response instanceof Attestation
        ? {credProps: {rk: state.resident}, prf: {enabled: state.prf}}
        : {prf: {results: {first: state.output}}}
    }
  }
  let previous: Credential
  const credentials = {
    create({publicKey: request}: {publicKey: PublicKeyCredentialCreationOptions}) {
      expect(request.authenticatorSelection).toMatchObject({
        authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required'
      })
      expect(request.extensions?.prf).toEqual({})
      handle = bytes(request.user.id)
      return new Credential(new Attestation(clientData('webauthn.create', request.challenge)))
    },
    get({publicKey: request}: {publicKey: PublicKeyCredentialRequestOptions}) {
      expect(request.userVerification).toBe('required')
      expect(request.allowCredentials).toHaveLength(1)
      expect(bytes(request.allowCredentials![0].id)).toEqual(id)
      if (request.extensions?.prf?.eval) state.salts.push(bytes(request.extensions.prf.eval.first))
      if (state.replay) return previous
      previous = new Credential(new Assertion(clientData('webauthn.get', request.challenge)))
      return previous
    }
  }
  const globals = {
    navigator: {credentials}, isSecureContext: true, location: new URL(origin),
    PublicKeyCredential: Credential, AuthenticatorAttestationResponse: Attestation, AuthenticatorAssertionResponse: Assertion
  }
  const restore = Object.entries(globals).map(([key, value]) => {
    const prop = Object.getOwnPropertyDescriptor(globalThis, key)
    Object.defineProperty(globalThis, key, {configurable: true, value})
    return () => prop ? Object.defineProperty(globalThis, key, prop) : Reflect.deleteProperty(globalThis, key)
  })
  return {state, secret, [Symbol.dispose]() { for (const reset of restore) reset() }}
}

const enroll = () => registerPasskey('Local wallet', 'did:zweb:solo:test')

test('local enrollment proves possession and returns PRF bytes separately from persistent state', async () => {
  using authenticator = device()
  const {state, secret} = authenticator
  const {passkey, prf} = await enroll()
  expect(passkey.prf).toBe(true)
  expect(Object.keys(passkey).sort()).toEqual(['backupEligible', 'counter', 'handle', 'id', 'prf', 'publicKey'])
  expect(prf).toEqual(Uint8Array.from(secret))
  expect(bytes(state.output!)).toEqual(Buffer.alloc(32))
  state.output = raw(secret)
  state.count = 1
  const next = await verifyPasskey(passkey, 'unlock')
  expect(next.passkey.counter).toBe(1)
  expect(next.prf).toEqual(prf)
  expect(new Set(state.challenge).size).toBe(3)
  expect(state.salts).toEqual(Array(2).fill(hash(JSON.stringify(['zweb.local.prf/1', origin, passkey.handle]))))
  state.count = 2
  state.output = undefined
  await expect(verifyPasskey(next.passkey, 'unlock')).rejects.toThrow('required local vault key')
  state.output = raw(randomBytes(31))
  await expect(verifyPasskey(next.passkey, 'unlock')).rejects.toThrow('required local vault key')
})

test('authenticators without PRF can unlock with zero counters and a scoped credential', async () => {
  using authenticator = device()
  const {state} = authenticator
  state.prf = false
  state.flags = 0x0d
  state.omitHandle = true
  const {passkey, prf} = await enroll()
  expect(passkey.prf).toBe(false)
  expect(prf).toBeUndefined()
  state.flags = 0x1d
  expect(await verifyPasskey(passkey, 'unlock')).toEqual({passkey})
  expect(state.salts).toHaveLength(0)
  state.replay = true
  await expect(verifyPasskey(passkey, 'unlock')).rejects.toThrow()
})

test('enrollment rejects invalid attested IDs, algorithms, resident flags, device scope and proof of possession', async () => {
  for (const invalid of [{mismatchedAttestedId: true}, {algorithm: -257}, {resident: false},
    {attachment: 'cross-platform'}, {otherSigner: true}, {flags: 1}, {rp: 'other.example'}, {count: 1}]) {
    using authenticator = device()
    Object.assign(authenticator.state, invalid)
    await expect(enroll()).rejects.toThrow()
  }
})

test('rejects forged, malformed, wrongly scoped and unverified assertions', async () => {
  using authenticator = device()
  const {state} = authenticator
  state.prf = false
  const {passkey} = await enroll()
  const valid = {...state}
  for (const invalid of [
    {otherSigner: true}, {invalidDer: true}, {wrongId: true}, {wrongHandle: true}, {rp: 'other.example'},
    {client: {type: 'webauthn.create'}}, {client: {origin: 'https://wallet.example:444'}},
    {client: {challenge: 'stale'}}, {client: {crossOrigin: true}}, {client: {topOrigin: origin}},
    ...[0, 1, 4, 0x0d, 0x15, 0x45, 0x85].map(flags => ({flags}))
  ]) {
    Object.assign(state, valid, invalid)
    await expect(verifyPasskey(passkey, 'unlock')).rejects.toThrow()
  }
  Object.assign(state, valid, {count: 3})
  const {passkey: updated} = await verifyPasskey(passkey, 'unlock')
  for (state.count = 0; state.count <= 3; state.count++) {
    await expect(verifyPasskey(updated, 'unlock')).rejects.toThrow()
  }
})
