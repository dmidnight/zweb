// Rebuild from committed source in an empty directory. Never regenerate in place.
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {dirname,join,resolve} from 'node:path'
import {strict as assert} from 'node:assert'

const root=resolve(import.meta.dir,'..')
const bindgen=Bun.env.WASM_BINDGEN || 'wasm-bindgen'
const env:Record<string,string|undefined>={
  PATH:Bun.env.PATH,HOME:Bun.env.HOME,RUSTUP_HOME:Bun.env.RUSTUP_HOME,
  CARGO_HOME:Bun.env.CARGO_HOME,CARGO_NET_OFFLINE:'true',WASM_BINDGEN:bindgen
}
function capture(cmd:string[],cwd=root) {
  const r=Bun.spawnSync(cmd,{cwd,env,stdin:'ignore',stderr:'inherit',timeout:600_000})
  if(!r.success)throw Error('Failed to run '+cmd[0])
  return r.stdout
}
const sha=(bytes:Buffer)=>new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
const git=(...args:string[])=>capture(['git',...args])
const commit=git('rev-parse','HEAD').toString().trim()
const files=git('ls-tree','-rz','--name-only',commit,'--','crates/proofs','scripts/proofs-build.ts')
  .toString().split('\0').filter(Boolean)
const tmp=mkdtempSync(join(tmpdir(),'zweb-proof-check-'))
try{
  const version=capture([bindgen,'--version'],tmp).toString().trim()
  assert.equal(version,'wasm-bindgen 0.2.130')
  function checked(name:string){
    const bytes=git('show',commit+':'+name)
    assert(bytes.equals(readFileSync(join(root,name))),'Working file differs from commit: '+name)
    return bytes
  }
  for(const name of files){
    const destination=join(tmp,name)
    mkdirSync(dirname(destination),{recursive:true})
    writeFileSync(destination,checked(name))
  }
  capture([process.execPath,'--no-env-file','scripts/proofs-build.ts'],tmp)
  const outputs=['zweb_proofs_bg.wasm','zweb_proofs.js','proof-worker.js'].map(file=>{
    const name='apps/console/public/assets/'+file
    const built=readFileSync(join(tmp,name))
    const expected=checked(name)
    assert(expected.equals(built),'Rebuild mismatch for '+file+' expected '+sha(expected)+' got '+sha(built))
    return {file,bytes:built.byteLength,sha256:sha(built)}
  })
  assert.equal(git('rev-parse','HEAD').toString().trim(),commit)
  console.log(JSON.stringify({profile:'zweb.proofs-rebuild/1',commit,bindgen:version,
    rust:capture(['rustc','+1.96.0','--version'],tmp).toString().trim(),outputs},null,2))
}finally{
  rmSync(tmp,{force:true,recursive:true})
}
