// Shared by the browser and the offline recovery tool. Only the sealed archive
// contains the recovery salt and storage secret. Neither is a server identifier.
export type WalletBackup = {
  profile: 'zweb.wallet-backup/2'
  account: {origin:string, userId:string, salt:string}
  storage: string
}

export function base64url(value:Uint8Array) {
  return btoa(String.fromCharCode(...value)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}

export function decodeSecret(value:string) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{43}$/.test(value)) throw Error('Invalid wallet material.')
  const raw = Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0))
  if (raw.length !== 32 || !raw.some(Boolean) || base64url(raw) !== value) {
    raw.fill(0)
    throw Error('Invalid wallet material.')
  }
  return raw
}

export function validateBackup(input:unknown,expectedOrigin?:string): WalletBackup {
  const backup = input as WalletBackup
  if (backup?.profile !== 'zweb.wallet-backup/2' || Object.keys(backup).length !== 3 ||
      typeof backup.account?.origin !== 'string' || Object.keys(backup.account).length !== 3) throw Error('Invalid wallet archive.')
  const {origin,userId,salt} = backup.account
  const url = new URL(origin)
  if (origin !== url.origin || (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost')) ||
      (expectedOrigin !== undefined && origin !== expectedOrigin)) throw Error('This backup belongs to a different workspace.')
  for (const value of [userId,salt,backup.storage]) decodeSecret(value).fill(0)
  return backup
}

export function createRecovery(origin:string,userId:string,storage:string): WalletBackup {
  const salt = crypto.getRandomValues(new Uint8Array(32))
  try {
    return validateBackup({profile:'zweb.wallet-backup/2',account:{origin,userId,salt:base64url(salt)},storage})
  } finally { salt.fill(0) }
}

// New random salt for every enrollment. Changing the archived storage secret,
// origin or user changes the ML-DSA key, so the service rejects a substituted kit.
export async function recoverySeed(backup:WalletBackup) {
  const {origin,userId,salt} = validateBackup(backup).account
  const info = new TextEncoder().encode(JSON.stringify(['zweb.recovery.seed/2',origin,userId]))
  const ikm = decodeSecret(backup.storage)
  const randomness = decodeSecret(salt)
  try {
    const key = await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits'])
    const bits = await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-512',salt:randomness,info},key,256)
    return new Uint8Array(bits)
  } finally { ikm.fill(0); randomness.fill(0) }
}
