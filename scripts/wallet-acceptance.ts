// The same checks run in the full release plan. The standalone command
// needs only Bun, Rust, OpenSSL and Playwright Chromium on a local machine.
import {resolve} from 'node:path'

export const walletChecks=[
  ['local-records','scripts/local-records-check.ts','--large'],
  ['control-recovery','scripts/control-recovery.ts'],
  ['edge','scripts/edge-e2e.ts'],
  ['directory','scripts/directory-e2e.ts'],
  ['provider-wallet','scripts/provider-wallet.ts'],
  ['native-wallet','scripts/native-wallet.ts'],
  ['cross-origin-wallet','scripts/cross-origin-wallet.ts'],
  ['edge-lease','scripts/edge-lease.ts']
] as const

if(import.meta.main){
  const cwd=resolve(import.meta.dir,'..')
  const env:Record<string,string|undefined>={}
  for(const key of ['PATH','HOME','TMPDIR','LANG','RUSTUP_HOME','CARGO_HOME','PLAYWRIGHT_BROWSERS_PATH']){
    if(Bun.env[key])env[key]=Bun.env[key]
  }
  function run(...cmd:string[]){
    const result=Bun.spawnSync(cmd,{cwd,env,stdin:'ignore',stdout:'inherit',stderr:'inherit'})
    if(!result.success)throw Error('Wallet acceptance failed at '+cmd.slice(1).join(' '))
  }
  run(process.execPath,'--no-env-file','run','build')
  run('cargo','+1.96.0','build','--locked','--manifest-path','backend/Cargo.toml','--bin','web5','--example','zec_fixture')
  for(const [name,path,...args] of walletChecks){
    console.log('Checking',name)
    run(process.execPath,'--no-env-file',path,...args)
  }
  console.log('All',walletChecks.length,'DID wallet checks passed using disposable clients and local fixtures.')
}
