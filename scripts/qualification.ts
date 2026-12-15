// Release checks and independent review are different kinds of evidence.
// Bind local results to source bytes even before the release has a commit.
import {readFileSync, lstatSync} from 'node:fs'
import {resolve} from 'node:path'
export const root = resolve(import.meta.dir, '..')
export const sha = (bytes: Uint8Array|string) => new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
function git(...args:string[]) {
  const r = Bun.spawnSync(['git',...args], {cwd:root, stdin:'ignore'})
  if (!r.success) throw Error('Git source inventory unavailable')
  return r.stdout.toString()
}
export function source() {
  const hash = new Bun.CryptoHasher('sha256')
  const files = git('ls-files','--cached','--others','--exclude-standard','-z').split('\0').filter(Boolean).sort()
  for (const file of files) {
    const path = resolve(root,file)
    const stat = lstatSync(path,{throwIfNoEntry:false})
    if (!stat) continue
    if (!stat.isFile()) throw Error('Unexpected non-file release input')
    hash.update(JSON.stringify([file,stat.mode & 0o111,sha(readFileSync(path))])+'\n')
  }
  return {commit:git('rev-parse','HEAD').trim(), dirty:!!git('status','--porcelain'), digest:hash.digest('hex')}
}
export type Source = ReturnType<typeof source>
export type Check = {name:string,exit:number,durationMs:number,logDigest:string}
export type Qualification = {source:Source,release:boolean,passed:boolean,checks:Check[]}
export const crates=['backend','apps/orchard','apps/audit','crates/treasury-wallet','crates/treasury','crates/treasury-observer']
export const mandatory = [
  'build','types',...crates.flatMap(dir=>['test-'+dir.split('/').at(-1),'build-'+dir.split('/').at(-1)]),
  'identity-core','device-signature','pq-signature','pq-kem','authority-build','authority-suite','candidate-profiles','proofs-native','proofs-cli','suite','audit-vectors','runtime','constraints','wallet',
  'pq-wallet','pq-payments','pq-dwn','mesh','portable','recovery-wallet','device-link',
  'local-records','control-recovery','edge','directory','provider-wallet','native-wallet','cross-origin-wallet','edge-lease',
  'storage','transfer','dwn-replication','lease','marketplace','market-age',
  'private-proof','keyboard','peer-ui','orchard','database-role','three-domains','fourth-domain',
  'founding','custody-drill','factory','failover','restore','image','zakura','manifest'
]
export const gateChecks:Record<string,string[]> = {
  A01:['suite','runtime'], A02:['three-domains'], A03:['three-domains','factory','edge','native-wallet'], A04:['suite','factory'],
  A05:['three-domains','suite'], A06:['audit-vectors','three-domains','directory','local-records'], A07:['test-backend','storage','transfer','control-recovery','native-wallet'],
  A08:['peer-ui','marketplace','market-age'], A09:['failover','restore','custody-drill'], A10:['keyboard','wallet'],
  A11:['suite','factory'], A12:['suite','portable'], A13:['fourth-domain'], A14:['suite','wallet'],
  A15:['suite','runtime'], A16:['suite','test-backend'], A17:['founding','custody-drill'], A18:['suite','founding'],
  A19:['suite','recovery-wallet','device-link','control-recovery'], A20:['suite','restore'], A21:['marketplace','lease','edge-lease','test-treasury','test-treasury-observer'],
  A22:['suite','audit-vectors','edge','directory','native-wallet'], A23:['test-audit','audit-vectors'], A24:['suite'], A25:['suite'], A26:['suite'],
  A27:['test-backend','restore'], A28:['runtime','manifest'], A29:['suite','constraints'], A30:['suite'],
  A31:['suite','constraints'], A32:['suite'],
  identity:['identity-core','portable','recovery-wallet','device-link','wallet','storage','control-recovery','native-wallet','directory','cross-origin-wallet'],
  independence:['mesh','dwn-replication','peer-ui','custody-drill','edge','directory','provider-wallet','native-wallet','local-records','cross-origin-wallet'],
  settlement:['zakura','orchard','marketplace','lease','edge-lease','test-treasury-wallet','test-treasury','test-treasury-observer'],
  factory:['factory','three-domains'], privacy:['private-proof','proofs-native','market-age'],
  operations:['failover','restore','database-role'], security:['authority-suite','candidate-profiles','pq-wallet','pq-payments','pq-dwn','device-link','transfer','runtime','image','device-signature','pq-signature','pq-kem','manifest',
    'local-records','control-recovery','edge','directory','native-wallet','cross-origin-wallet','edge-lease']
}
export const fieldGaps:Record<string,string> = {
  identity:'Physical device loss, independent recovery custodians, reissuance and authority continuity.',
  independence:'Independently operated hosts, public routing without original operator, recovery after partitions.',
  settlement:'Funded listing, sale, consecutive leases, finality, reorganization, old vault sweep and independent control.',
  factory:'Distinct operators and models, real provider scope and revocation, independent reproduction.',
  privacy:'Independent cryptographic review, issuer status, retention and metadata exposure.',
  operations:'Verify writer fencing, isolated restore and integrity of acknowledged receipts after recovery.',
  security:'Independent security review and remediation, reviewed proof rebuild and release provenance.'
}
