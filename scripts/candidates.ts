// Pin candidate implementations separately from independently qualified suites.
// --write is a maintainer action. Ordinary checks never regenerate these pins.
import {readFileSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import assert from 'node:assert/strict'
import {root,sha} from './qualification.ts'
import {surfaces} from './launch.ts'
const shared=['crates/authority/Cargo.toml','crates/authority/Cargo.lock','crates/authority/src/lib.rs',
 'backend/src/common.rs','backend/src/custody.rs','packages/pq/index.ts','packages/pq/asset.ts','packages/pq/bindings.d.ts',
 'crates/signature/src/lib.rs','crates/signature/Cargo.toml']
const cli=(name:string)=>'crates/authority/src/bin/zweb-'+name+'.rs'
const domain=(name:string)=>'crates/authority/src/'+name+'.rs'
const extra:Record<typeof surfaces[number],string[]>={
 identity:['packages/identity/index.ts','packages/identity/kit.ts','backend/src/portable.rs','backend/src/identity.rs',cli('authority'),'crates/authority/tests/operator.rs','crates/identity/src/lib.rs'],
 wallet:['crates/device-signature/Cargo.toml','crates/device-signature/Cargo.lock','crates/device-signature/src/lib.rs',
  'apps/console/public/assets/device_signature.js','apps/console/public/assets/device_signature_bg.wasm','apps/console/public/assets/device_worker.js',
  'scripts/device-signature.ts','apps/console/src/device-keys.ts','apps/console/src/Wallet.tsx','apps/console/src/main.tsx','apps/console/src/device-signature.ts','apps/console/src/wallet-backup.ts',
  'backend/src/auth/link.rs','apps/verifier/passkey.ts','scripts/link-e2e.ts','apps/console/src/DeviceLink.tsx','apps/console/src/device-link.ts','apps/console/src/link-crypto.ts',
  'crates/kem/Cargo.lock','crates/kem/Cargo.toml','crates/kem/src/lib.rs','packages/kem/index.ts','packages/kem/asset.ts','packages/kem/zweb_kem.js','packages/kem/zweb_kem_bg.wasm',
  domain('identity'),'backend/src/auth.rs','backend/src/auth/witnessed.rs','scripts/pq-wallet.ts','apps/console/src/witnessed.ts','apps/console/src/session.ts','apps/console/src/account-recovery.ts','apps/console/src/WitnessedSecurity.tsx','apps/console/src/WitnessedApproval.tsx','apps/console/src/WitnessedHistory.tsx'],
 governance:[cli('governance'),'packages/adoption/archive.ts','packages/adoption/receive.ts','packages/kernel/index.ts','backend/src/kernel.rs','backend/src/witness.rs','scripts/custody-relay.ts','backend/src/journal.rs','apps/audit/src/main.rs','apps/verifier/index.ts'],
 discovery:[domain('identity'),'crates/discovery/src/witnessed.rs','crates/discovery/src/network.rs','backend/src/network/pq.rs','apps/console/src/WitnessedDiscovery.tsx'],
 storage:['backend/src/dwn.rs','backend/src/dwn/batch.rs','backend/src/dwn/transfer.rs','backend/src/dwn/transfer_wire.rs',
  'backend/src/dwn/objects.rs','backend/src/http.rs','backend/src/storage.rs','backend/src/storage/blobs.rs','backend/src/storage/archive.rs','db/migrations/001_realm.sql',
  'apps/console/src/drive-transfer.ts','apps/console/src/drive-zip.ts','scripts/recovery-wallet-offline.ts','scripts/storage-e2e.ts','scripts/transfer-e2e.ts','backend/src/dwn/signature.rs','packages/dwn/index.ts','packages/dwn/drive.ts',
  'apps/console/src/Storage.tsx','apps/console/src/drive-sync.ts','apps/console/src/drive-files.ts',cli('seal'),'scripts/pq-dwn.ts','apps/console/src/SealedFiles.tsx'],
 credentials:[cli('credential'),'backend/src/dcx.rs','backend/src/openid.rs','backend/src/market.rs','backend/src/marketage.rs','backend/src/federation.rs','packages/marketplace/index.ts'],
 agents:['backend/src/machine.rs','backend/src/delegation.rs','backend/src/worker.rs','packages/kernel/delegation.ts','scripts/workload.ts','scripts/factory-envelope.ts',
  'crates/kem/Cargo.lock','crates/kem/Cargo.toml','crates/kem/src/lib.rs','scripts/kem.ts',
  'packages/kem/index.ts','packages/kem/asset.ts','packages/kem/zweb_kem.js','packages/kem/zweb_kem_bg.wasm',
  cli('agent'),domain('storage'),domain('wallet'),domain('identity')],
 payments:['backend/src/lease.rs','backend/src/vault.rs','crates/treasury/src/main.rs','crates/treasury-observer/src/main.rs',cli('pay'),'scripts/renew-lease.ts','scripts/pq-payments.ts'],
 distribution:['scripts/release-signature.ts','scripts/readiness.ts','scripts/review.ts',cli('update'),'scripts/attest.ts','scripts/pq-distribution.ts']
}
const read=(path:string)=>readFileSync(join(root,path))
const bundles=surfaces.map(name=>{
 const files=[...shared,domain(name),...extra[name]].sort().map(path=>[path,sha(read(path))])
 return {name,implementation:'zweb.candidate.'+name+'/1#sha256:'+sha(JSON.stringify(files)),files}
})
const file='contracts/pq-candidates.json'
const bytes=JSON.stringify({profile:'zweb.pq-candidates/1',assurance:'experimental',bundles},null,2)+'\n'
if(Bun.argv[2]==='--write')writeFileSync(join(root,file),bytes)
else{
 assert(read(file).equals(Buffer.from(bytes)),'Candidate implementation changed. Review the diff and regenerate the candidate pins.')
 const log=read('.local/qualification/authority-suite.log').toString()
 for(const {name,implementation} of bundles){
  const outcomes=log.split('\n').filter(line=>line.startsWith('test '+name+'::')&&line.endsWith(' ... ok'))
  assert(outcomes.length>0,'No passing exercise for '+name)
  console.log(implementation,outcomes.length,'library exercises')
 }
}
