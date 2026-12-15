// Qualification runs in private test environments. Only digests and timings
// belong in distributable reports. Full logs remain local.
import {mkdirSync,writeFileSync,readFileSync} from 'node:fs'
import {resolve} from 'node:path'
import {source,crates,mandatory,type Check} from './qualification.ts'
import {walletChecks} from './wallet-acceptance.ts'

const release=Bun.argv.includes('--release')
const root=resolve(import.meta.dir,'..')
const env:Record<string,string|undefined>={...Bun.env}
for(const key in env)if(/^(ZWEB_|WEB5_|X402_|PG|DATABASE_URL|DATA_DIR|OLLAMA_|COMPOSE_|ZEC_|ZEBRA_|CARGO_TARGET_DIR)/.test(key))delete env[key]
const out=resolve(root,'.local/qualification')
mkdirSync(out,{mode:0o700,recursive:true})
const sha=(bytes:Uint8Array|string)=>new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
const locks=['bun.lock','crates/authority/Cargo.lock','crates/device-signature/Cargo.lock','crates/signature/Cargo.lock','crates/kem/Cargo.lock','crates/identity/Cargo.lock','crates/discovery/Cargo.lock','crates/proofs/Cargo.lock',...crates.map(dir=>dir+'/Cargo.lock')]
const report={source:source(),release,started:new Date(),platform:process.platform,bun:Bun.version,
 locks:locks.map(name=>({name,sha256:sha(readFileSync(resolve(root,name)))})),checks:[] as Check[],passed:false}
const save=()=>writeFileSync(resolve(out,'report.json'),JSON.stringify(report,null,2)+'\n',{mode:0o600})
// CI runners are disposable. Keep the private log on the runner and expose
// only a known test file, source positions and a fixed error category.
function failureSite(cmd:string[],stderr:Buffer){
 const test=cmd.find(arg=>/^scripts\/[a-z0-9-]+\.ts$/.test(arg))
 if(!test)return ''
 const error=stderr.toString()
 const stage=test==='scripts/native-wallet.ts'&&['install','offline-create','providers','folder-write','folder-receipts',
   'qr-pair','failover','replacement','note-write','revoke','stale-denial','outage']
   .find(value=>error.split('\n').includes('Native wallet stage: '+value))
 const category=['AssertionError','TimeoutError','TypeError','RangeError'].find(name=>error.includes(name))??'Failure'
 const positions=error.split(test+':').slice(1).flatMap(frame=>{
   const match=/^([0-9]{1,5}:[0-9]{1,4})\b/.exec(frame)
   return match?[match[1]]:[]
 })
 return ' '+category+' in '+test+(stage?' during '+stage:'')+
   (positions.length?' at '+[...new Set(positions)].slice(0,3).join(', '):'')+'.'
}
function run(name:string,...cmd:string[]){
 const start=Date.now()
 console.log('Running',name)
 const r=Bun.spawnSync(cmd,{cwd:root,env,stdin:'ignore',timeout:1800000})
 const log=Buffer.concat([r.stdout,r.stderr])
 writeFileSync(resolve(out,name+'.log'),log,{mode:0o600})
 report.checks.push({name,exit:r.exitCode,durationMs:Date.now()-start,logDigest:sha(log)})
 save()
 if(!r.success)throw Error(name+' failed.'+failureSite(cmd,r.stderr)+' See '+resolve(out,name+'.log'))
 console.log('Passed',name)
}
const bun=(name:string,...args:string[])=>run(name,process.execPath,'--no-env-file',...args)
save()
bun('build','run','build')
bun('types','run','typecheck')
for(const dir of crates){
 const args=['--locked','--manifest-path',dir+'/Cargo.toml']
 run('test-'+dir.split('/').at(-1),'cargo','+1.96.0','test',...args,
    ...(dir==='crates/treasury-wallet'?['--features','fixture']:[]),
    ...(release&&dir.startsWith('crates/treasury')?['--release']:[]))
 run('build-'+dir.split('/').at(-1),'cargo','+1.96.0','build','--bins',...(release?['--release']:[]),...args)
}
run('identity-core','cargo','+1.96.0','test','--locked','--manifest-path','crates/identity/Cargo.toml')
run('device-signature','cargo','+1.96.0','test','--locked','--manifest-path','crates/device-signature/Cargo.toml')
for(const name of ['signature','kem'])
 run('pq-'+name,'cargo','+1.96.0','test','--locked','--manifest-path','crates/'+name+'/Cargo.toml')
bun('authority-build','run','build:authority')
bun('authority-suite','run','test:authority')
bun('candidate-profiles','scripts/candidates.ts')
run('proofs-native','cargo','+1.96.0','test','--locked','--release','--manifest-path','crates/proofs/Cargo.toml')
run('proofs-cli','cargo','+1.96.0','build','--locked','--release','--manifest-path','crates/proofs/Cargo.toml')
bun('suite','run','test')
bun('audit-vectors','run','test:audit')
bun('runtime','scripts/fingerprint.ts','--check')
bun('constraints','run','check:formal')
bun('wallet','scripts/e2e.ts')
bun('pq-wallet','scripts/pq-wallet.ts',...(release?['--optimized']:[]))
bun('pq-payments','scripts/pq-payments.ts')
bun('pq-dwn','scripts/pq-dwn.ts',...(release?['--optimized']:[]))
run('mesh','cargo','+1.96.0','test','--locked','--manifest-path','crates/discovery/Cargo.toml','--all-targets')
bun('portable','scripts/portable-e2e.ts')
bun('recovery-wallet','scripts/recovery-wallet.ts')
bun('device-link','scripts/link-e2e.ts',...(release?['--optimized']:[]))
for(const [name,path,...args] of walletChecks)bun(name,path,...args,...(release?['--optimized']:[]))
bun('storage','scripts/storage-e2e.ts',...(release?['--optimized']:[]))
bun('transfer','scripts/transfer-e2e.ts',...(release?['--optimized']:[]))
bun('dwn-replication','scripts/dwn-replication.ts',...(release?['--optimized']:[]))
bun('lease','scripts/lease-e2e.ts')
bun('marketplace','scripts/market-e2e.ts',...(release?['--optimized']:[]))
bun('market-age','scripts/market-age-e2e.ts',...(release?['--optimized']:[]))
bun('private-proof','scripts/proofs-e2e.ts')
bun('keyboard','scripts/accessibility.ts')
bun('peer-ui','apps/console/federation.e2e.ts',...(release?['--optimized']:[]))
bun('orchard','run','test:orchard')
bun('database-role','scripts/db-role-test.ts')
bun('three-domains','scripts/decisive.ts','--race','--reserve',...(release?['--optimized']:[]))
bun('fourth-domain','scripts/fourth-catalog.ts')
bun('founding','scripts/founding-e2e.ts','--compose')
bun('custody-drill','scripts/custody-drill.ts',...(release?['--optimized']:[]))
bun('factory','scripts/factory.ts',...(release?['--optimized']:[]))
bun('failover','scripts/ha.ts')
bun('restore','scripts/recovery-pg-test.ts')
if(release){
  bun('image','scripts/deployment.ts','qualify')
  bun('zakura','scripts/zakura.ts','test')
  bun('manifest','scripts/attest.ts','snapshot')
}
if (report.source.digest !== source().digest) throw Error('Source changed during qualification. Rebuild and requalify.')
if (release && JSON.stringify(report.checks.map(c => c.name)) !== JSON.stringify(mandatory)) throw Error('Incomplete qualification plan')
report.passed=true
save()
console.log('Qualification passed. Retain private logs at',out)
