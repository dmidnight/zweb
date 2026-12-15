import {p256} from '@noble/curves/nist.js'
import {sha256} from '@noble/hashes/sha2.js'
import {base64URLStringToBuffer as decode, bufferToBase64URLString as encode} from '@simplewebauthn/browser'

// This is local unlock state only. Neither the credential nor its PRF is a DID key.
export type Passkey = {
  id: string
  handle: string
  publicKey: string
  counter: number
  backupEligible: boolean
  prf: boolean
}
type Verified = {passkey: Passkey, prf?: Uint8Array<ArrayBuffer>}

function requirePasskey(valid: unknown, message = 'The device could not verify this passkey.'): asserts valid {
  if (!valid) throw new Error(message)
}

function checkContext() {
  requirePasskey(globalThis.isSecureContext && globalThis.PublicKeyCredential && navigator.credentials &&
    location.origin !== 'null' && location.hostname,
    'Local passkeys need a secure browser context and a platform authenticator.')
}

function random() {
  return crypto.getRandomValues(new Uint8Array(32)).buffer
}

function digest(...fields: string[]) {
  return Uint8Array.from(sha256(JSON.stringify(fields))).buffer
}

function checkClient(credential: Credential | null, type: 'webauthn.create' | 'webauthn.get', challenge: ArrayBuffer) {
  requirePasskey(credential instanceof PublicKeyCredential && credential.type === 'public-key' &&
    credential.authenticatorAttachment !== 'cross-platform' &&
    credential.rawId.byteLength > 0 && credential.rawId.byteLength <= 1023 &&
    credential.id === encode(credential.rawId))
  const {clientDataJSON} = credential.response
  requirePasskey(clientDataJSON.byteLength <= 16384)
  const client = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(clientDataJSON))
  requirePasskey(client?.type === type && client.challenge === encode(challenge) &&
    client.origin === location.origin && (client.crossOrigin === undefined || client.crossOrigin === false) &&
    client.topOrigin === undefined)
  return credential
}

// https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data
function checkAuthenticator(raw: ArrayBuffer, attestedId?: string) {
  const bytes = new Uint8Array(raw)
  requirePasskey(bytes.length >= 37 && bytes.length <= 65536 &&
    sha256(location.hostname).every((byte, i) => bytes[i] === byte))
  const data = new DataView(raw)
  const flags = bytes[32]
  const backupEligible = !!(flags & 0x08)
  requirePasskey((flags & 0x05) === 0x05 && !(flags & 0x22) && // UP, UV, no reserved bits
    (!(flags & 0x10) || backupEligible) && !!(flags & 0x40) === !!attestedId)
  if (attestedId) {
    // Header, AAGUID, credential ID length, credential ID, COSE key. The browser
    // decodes the key from this same attestation via getPublicKey().
    requirePasskey(bytes.length >= 55)
    const end = 55 + data.getUint16(53)
    requirePasskey(end < bytes.length && encode(raw.slice(55, end)) === attestedId)
  } else {
    // Signed extension data is opaque to this verifier.
    requirePasskey(flags & 0x80 ? bytes.length > 37 && (bytes[37] >> 5) === 5 : bytes.length === 37)
  }
  return {counter: data.getUint32(33), backupEligible}
}

export async function registerPasskey(name: string, did: string): Promise<Verified> {
  checkContext()
  const handle = random()
  const challenge = digest('zweb.local.create/1', location.origin, did, encode(handle), encode(random()))
  const publicKey: PublicKeyCredentialCreationOptions & {hints: string[]} = {
    rp: {id: location.hostname, name: 'Zweb'},
    user: {id: handle, name: name.trim() || 'Zweb wallet', displayName: name.trim() || 'Zweb wallet'},
    challenge, timeout: 120000, hints: ['client-device'],
    pubKeyCredParams: [{type: 'public-key', alg: -7}],
    authenticatorSelection: {
      authenticatorAttachment: 'platform', residentKey: 'required', requireResidentKey: true, userVerification: 'required'
    },
    attestation: 'none',
    extensions: {credProps: true, prf: {}}
  }
  const credential = checkClient(await navigator.credentials.create({publicKey}), 'webauthn.create', challenge)
  const {response} = credential
  requirePasskey(response instanceof AuthenticatorAttestationResponse && response.getPublicKeyAlgorithm() === -7)
  const state = checkAuthenticator(response.getAuthenticatorData(), credential.id)
  const spki = response.getPublicKey()
  const extensions = credential.getClientExtensionResults()
  requirePasskey(spki && spki.byteLength === 91 && extensions.credProps?.rk !== false)
  // With attestation set to none, require a fresh signed assertion before
  // committing any vault or trusting any authenticator output.
  return verifyPasskey({
    id: credential.id, handle: encode(handle), publicKey: encode(spki), ...state,
    prf: extensions.prf?.enabled === true
  }, 'confirm registration')
}

export async function verifyPasskey(passkey: Passkey, reason: string): Promise<Verified> {
  checkContext()
  const {id, handle, publicKey: spki, counter, backupEligible, prf} = passkey
  requirePasskey(id.length > 0 && id.length <= 1364 && handle.length === 43 && spki.length === 122 &&
    Number.isInteger(counter) && counter >= 0 && counter <= 0xffffffff &&
    typeof backupEligible === 'boolean' && typeof prf === 'boolean')
  const credentialId = decode(id)
  const keyBytes = decode(spki)
  requirePasskey(encode(credentialId) === id && encode(decode(handle)) === handle && encode(keyBytes) === spki)
  const challenge = digest('zweb.local.check/1', location.origin, id, reason, encode(random()))
  const publicKey: PublicKeyCredentialRequestOptions & {hints: string[]} = {
    challenge, rpId: location.hostname, timeout: 120000, hints: ['client-device'],
    allowCredentials: [{id: credentialId, type: 'public-key', transports: ['internal']}],
    userVerification: 'required',
    extensions: prf ? {prf: {eval: {first: digest('zweb.local.prf/1', location.origin, handle)}}} : {}
  }
  const credential = checkClient(await navigator.credentials.get({publicKey}), 'webauthn.get', challenge)
  const {response} = credential
  requirePasskey(credential.id === id && response instanceof AuthenticatorAssertionResponse &&
    (response.userHandle === null || encode(response.userHandle) === handle))
  const state = checkAuthenticator(response.authenticatorData)
  requirePasskey(state.backupEligible === backupEligible &&
    (state.counter > counter || (state.counter === 0 && counter === 0)))

  // WebAuthn ES256 signatures are DER. Web Crypto verifies fixed-width r || s.
  const der = new Uint8Array(response.signature)
  requirePasskey(der.length >= 8 && der.length <= 72)
  const signature = p256.Signature.fromBytes(der, 'der')
  const signed = new Uint8Array(response.authenticatorData.byteLength + 32)
  signed.set(new Uint8Array(response.authenticatorData))
  signed.set(sha256(new Uint8Array(response.clientDataJSON)), response.authenticatorData.byteLength)
  const key = await crypto.subtle.importKey('spki', keyBytes, {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify'])
  requirePasskey(await crypto.subtle.verify({name: 'ECDSA', hash: 'SHA-256'}, key,
    Uint8Array.from(signature.toBytes('compact')), signed))

  const verified = {id, handle, publicKey: spki, ...state, prf}
  if (!prf) return {passkey: verified}
  const first = credential.getClientExtensionResults().prf?.results?.first
  requirePasskey(first?.byteLength === 32, 'The passkey did not provide the required local vault key.')
  const secret = ArrayBuffer.isView(first)
    ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength)
    : new Uint8Array(first)
  try {
    return {passkey: verified, prf: Uint8Array.from(secret)}
  } finally {
    secret.fill(0)
  }
}
