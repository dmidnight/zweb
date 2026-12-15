import { startAuthentication } from '@simplewebauthn/browser'
import { bytes, hash } from '../../../packages/kernel/index.ts'
import { api, command, enrollPasskey } from './session.ts'
import { chooseRecovery, requestProofs } from './WitnessedApproval'
import { createDeviceProof } from './device-keys'
import { devicePublic, signDevice } from './device-signature'
import { base64url, recoverySeed, validateBackup, type WalletBackup } from './wallet-backup'

type Status = { enabled: boolean, revision: string | null, fingerprint?: string, lastRecoveryFingerprint?: string }

export async function recoveryStatus(): Promise<Status> {
  return api('/api/auth/recovery/status')
}


// A replacement can commit while the browser is offline or unable to persist
// the file key. An authenticated user can finish the local restore without
// reusing the one-time server authority or accepting a substituted storage key.
export async function confirmStorageBackup(backup:WalletBackup,userId:string):Promise<void> {
  const {account} = validateBackup(backup,location.origin)
  if (account.userId !== userId) throw Error('Wrong wallet.')
  const {fingerprint,lastRecoveryFingerprint} = await recoveryStatus()
  const seed = await recoverySeed(backup)
  try {
    const recovered = hash(base64url(await devicePublic(seed)))
    if (recovered !== fingerprint && recovered !== lastRecoveryFingerprint) throw Error('Unknown recovery authority.')
  } finally { seed.fill(0) }
}

export async function enrollRecovery(backup: WalletBackup): Promise<void> {
  const {origin,userId} = validateBackup(backup,location.origin).account
  const {revision} = await recoveryStatus()
  const seed = await recoverySeed(backup)
  try {
    const publicKey = base64url(await devicePublic(seed))
    const proof = base64url(await signDevice(seed,bytes(['zweb.recovery.enroll.v2',origin,userId,revision,publicKey])))
    await command('/api/auth/recovery/set', {revision,publicKey,proof})
  } finally { seed.fill(0) }
}

export async function disableRecovery(): Promise<void> {
  const { revision } = await recoveryStatus()
  await command('/api/auth/recovery/set', { revision, publicKey: null })
}

// Credentials are replaced atomically at the service. Only after confirmation
// may the caller persist the archived storage secret on this device.
export async function recoverAccount(backup: WalletBackup): Promise<void> {
  const {origin,userId} = validateBackup(backup,location.origin).account
  const {start} = await api('/api/auth/recover/start')
  const sign = async (message:unknown) => {
    const seed = await recoverySeed(backup)
    try { return base64url(await signDevice(seed,bytes(message))) }
    finally { seed.fill(0) }
  }
  const proof = await sign(['zweb.recovery.start.v2',origin,userId,start])
  const {requestId, options, revision, confirmation, witnessedIntent, witnessed} = await api('/api/auth/recover/options', {userId,proof,start})
  if (options.user.id !== userId || options.rp.id !== location.hostname) throw Error('Wrong account or service.')
  const replacement = witnessedIntent ? await chooseRecovery(witnessed) : null
  const response = await enrollPasskey(options)
  const assertion = await startAuthentication({optionsJSON: {
    challenge: confirmation, rpId: location.hostname, userVerification: 'required',
    hints:['client-device'],
    allowCredentials: [{type:'public-key', id:response.id, transports:response.response.transports}], timeout:90000
  }})
  if (assertion.id !== response.id) throw Error('Wrong replacement passkey.')
  const device = await createDeviceProof('recover',requestId,options.challenge,response,userId)
  const signature = await sign(['zweb.recovery.replace.v2',origin,userId,revision,requestId,
    options.challenge,confirmation,response,assertion,device.devicePublicKey])
  const body = {requestId,response,assertion,signature,...device}
  let selected: Record<string,unknown> = body
  if (witnessedIntent) {
    if (replacement) selected = {...body, recoveryHistory:replacement.history}
    const {intent} = await api('/api/auth/witnessed/recovery-intent',selected)
    const digest = hash(['zweb.wallet.replace/1',revision,response,assertion,signature])
    const witnessedProofs = await requestProofs(intent,{action:'recover',userId,origin,digest,binding:replacement?.binding ?? witnessed})
    selected = {...selected,witnessedProofs}
  }
  const {user} = await api('/api/auth/recover/verify',selected)
  if (user?.id !== userId) throw Error('Wallet replacement was not confirmed.')
}
