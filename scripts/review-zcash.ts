// Limited reproducibility check. No user-supplied adapter, node or viewing key.
import {mkdirSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {root,source,sha} from './qualification.ts'

const before=source()
if(before.dirty)throw Error('Use a clean checkout for reviewer evidence')
const env:Record<string,string|undefined>={}
for(const key of ['PATH','HOME','TMPDIR','LANG','RUSTUP_HOME','CARGO_HOME','CARGO_PROFILE_DEV_DEBUG','CARGO_INCREMENTAL','PLAYWRIGHT_BROWSERS_PATH']){
  if(Bun.env[key]) env[key]=Bun.env[key]
}
const steps:{name:string;command:string[]}[]=[]
function check(name:string,...cmd:string[]){
  console.log('Checking',name)
  const p=Bun.spawnSync(cmd,{cwd:root,env,stdin:'ignore',stdout:'inherit',stderr:'inherit',timeout:1800000})
  if(!p.success)throw Error('Failed '+name)
  steps.push({name,command:[cmd[0]===process.execPath?'bun':cmd[0],...cmd.slice(1)]})
}
const bun=[process.execPath,'--no-env-file']
const rust=['cargo','+1.96.0','test','--locked','--manifest-path']
const out=join(root,'.local','zcash-review')
mkdirSync(out,{recursive:true,mode:0o700})
const path=join(out,'report.json')
function save(passed:boolean){
  writeFileSync(path,JSON.stringify({profile:'zweb.local-review/1',source:before,passed,
    environment:'isolated fixtures',liveSettlement:false,virtualPasskey:true,
    bun:Bun.version,platform:process.platform,steps},null,2)+'\n',{mode:0o600})
}
save(false)
check('runtime fingerprint',...bun,'scripts/fingerprint.ts','--check')
check('renewal client',...bun,'test','./scripts/renew-lease.test.ts')
check('lease and canonical settlement',...rust,'backend/Cargo.toml','--bin','web5','--','lease::','zebra::')
check('shielded note decryption',...rust,'apps/orchard/Cargo.toml')
check('independent observer',...rust,'crates/treasury-observer/Cargo.toml')
check('browser recovery',...bun,'scripts/lease-e2e.ts')
check('independent DID lease',...bun,'scripts/edge-lease.ts')
const after=source()
if(after.dirty||after.commit!==before.commit||after.digest!==before.digest)throw Error('Source changed during review')
save(true)
console.log('Local Zcash review passed with fixtures. No live settlement. Unsigned report SHA-256',sha(await Bun.file(path).bytes()))
