// Pin candidate implementations separately from independently qualified suites.
// --write is a maintainer action. Ordinary checks never regenerate these pins.
import {readFileSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import assert from 'node:assert/strict'
import {root,sha} from './qualification.ts'
import {surfaces} from './launch.ts'
const shared=['crates/authority/Cargo.toml','crates/authority/Cargo.lock','crates/authority/src/lib.rs',
 'crates/hybrid-signature/src/lib.rs','crates/hybrid-signature/Cargo.toml']
const cli=(name:string)=>'crates/authority/src/bin/zweb-'+name+'.rs'
const domain=(name:string)=>'crates/authority/src/'+name+'.rs'
const extra:Record<typeof surfaces[number],string[]>={
 identity:[cli('authority'),'crates/authority/tests/operator.rs','crates/identity/src/lib.rs'],
 wallet:[domain('identity'),'backend/src/auth.rs','backend/src/auth/hybrid.rs','scripts/hybrid-wallet.ts','apps/console/src/hybrid.ts','apps/console/src/session.ts','apps/console/src/account-recovery.ts','apps/console/src/HybridSecurity.tsx','apps/console/src/HybridApproval.tsx','apps/console/src/HybridHistory.tsx'],
 governance:[cli('governance')],
 discovery:[domain('identity'),'crates/discovery/src/hybrid.rs','crates/discovery/src/network.rs','backend/src/network/pq.rs','apps/console/src/HybridDiscovery.tsx'],
 storage:[cli('seal'),'scripts/pq-dwn.ts','apps/console/src/DwnHybrid.tsx'],
 credentials:[cli('credential')],
 agents:[cli('agent'),domain('storage'),domain('wallet'),domain('identity')],
 payments:[cli('pay'),'scripts/renew-lease.ts','scripts/pq-payments.ts'],
 distribution:[cli('update'),'scripts/attest.ts','scripts/pq-distribution.ts']
}
const read=(path:string)=>readFileSync(join(root,path))
const bundles=surfaces.map(name=>{
 const files=[...shared,domain(name),...extra[name]].sort().map(path=>[path,sha(read(path))])
 return {name,implementation:'zweb.candidate.'+name+'/1#sha256:'+sha(JSON.stringify(files)),files}
})
const file='contracts/hybrid-candidates.json'
const bytes=JSON.stringify({profile:'zweb.hybrid-candidates/1',assurance:'experimental',bundles},null,2)+'\n'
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
