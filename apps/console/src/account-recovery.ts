// The private authority belongs only in the encrypted, offline recovery archive.
import { startAuthentication, startRegistration } from '@simplewebauthn/browser'
import { hash, keypair } from '../../../packages/kernel/index.ts'
import { api, command } from './session.ts'
import { chooseRecovery, requestProofs } from './HybridApproval'

export type Recovery = { origin: string, userId: string, privateJwk: JsonWebKey }
type Status = { enabled: boolean, revision: string | null, fingerprint?: string }

export async function createRecovery(userId: string): Promise<Recovery> {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { userId, origin: location.origin, privateJwk: await crypto.subtle.exportKey('jwk', keys.privateKey) }
}

function authority(recovery: Recovery) {
  if (recovery.origin !== location.origin || !/^[a-zA-Z0-9_-]{43}$/.test(recovery.userId) ||
      recovery.privateJwk?.kty !== 'EC' || recovery.privateJwk.crv !== 'P-256' || !recovery.privateJwk.d) {
    throw Error('This recovery kit is invalid or belongs to another wallet service.')
  }
  const pair = keypair(recovery.privateJwk)
  if (pair.publicKey.x !== recovery.privateJwk.x || pair.publicKey.y !== recovery.privateJwk.y) {
    throw Error('The recovery key does not match its public key.')
  }
  return pair
}

export async function recoveryStatus(): Promise<Status> {
  return api('/api/auth/recovery/status')
}

export async function enrollRecovery(recovery: Recovery): Promise<void> {
  const { publicKey, sign } = authority(recovery)
  const { revision } = await recoveryStatus()
  const proof = sign(['zweb.recovery.enroll.v1', location.origin, recovery.userId, revision, publicKey])
  await command('/api/auth/recovery/set', { revision, publicKey, proof })
}

export async function disableRecovery(): Promise<void> {
  const { revision } = await recoveryStatus()
  await command('/api/auth/recovery/set', { revision, publicKey: null })
}

// Call from the logged-out page. The caller restores local secrets separately
// and reloads only after a successful rebind has set a new HttpOnly session.
export async function recoverAccount(recovery: Recovery): Promise<void> {
  const { sign } = authority(recovery)
  const { origin, userId } = recovery
  const { start } = await api('/api/auth/recover/start')
  const proof = sign(['zweb.recovery.start.v1', origin, userId, start])
  const { requestId, options, revision, confirmation, hybridIntent, hybrid } = await api('/api/auth/recover/options', { userId, proof, start })
  if (options.user.id !== userId || options.rp.id !== location.hostname) throw Error('Wrong account or service.')
  const replacement = hybridIntent ? await chooseRecovery(hybrid) : null
  const response = await startRegistration({ optionsJSON: options })
  const assertion = await startAuthentication({ optionsJSON: {
    challenge: confirmation, rpId: location.hostname, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: response.id }], timeout: 90000
  } })
  const signature = sign(['zweb.recovery.replace.v1', origin, userId, revision, requestId,
    options.challenge, confirmation, response, assertion])
  const body = { requestId, response, assertion, signature }
  if (hybridIntent) {
    const selected = replacement ? { ...body, recoveryHistory: replacement.history } : body
    const { intent } = await api('/api/auth/hybrid/recovery-intent', selected)
    const digest = hash(['zweb.wallet.replace/1', revision, response, assertion, signature])
    const hybridProofs = await requestProofs(intent, { action: 'recover', userId, origin, digest, binding: replacement?.binding ?? hybrid })
    await api('/api/auth/recover/verify', { ...selected, hybridProofs })
  } else {
    await api('/api/auth/recover/verify', body)
  }
}
