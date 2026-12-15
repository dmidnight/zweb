// Compile the local Rust command boundary for an isolated browser worker.
import {copyFileSync,mkdirSync,writeFileSync} from 'node:fs'
import {resolve} from 'node:path'
const root=resolve(import.meta.dir,'..')
process.chdir(root)
function run(cmd:string[]){
 const env={...Bun.env}
 if(cmd[0]==='cargo'&&env.HOME)env.RUSTFLAGS=[env.RUSTFLAGS,'--remap-path-prefix='+env.HOME+'=/build'].filter(Boolean).join(' ')
 const p=Bun.spawnSync(cmd,{env,stdout:'inherit',stderr:'inherit'})
 if(!p.success)throw Error('Proof build failed')
}
if(!Bun.argv.includes('--prebuilt')){
 run(['cargo','+1.96.0','build','--manifest-path','crates/proofs/Cargo.toml','--release','--target','wasm32-unknown-unknown','--lib','--locked'])
 run([Bun.env.WASM_BINDGEN??'wasm-bindgen','--target','web','--out-dir','crates/proofs/pkg','crates/proofs/target/wasm32-unknown-unknown/release/zweb_proofs.wasm'])
}
const assets='apps/console/public/assets/'
mkdirSync(assets,{recursive:true})
for(const file of ['zweb_proofs.js','zweb_proofs_bg.wasm'])copyFileSync('crates/proofs/pkg/'+file,assets+file)
writeFileSync(assets+'proof-worker.js',`import init,{execute} from './zweb_proofs.js'
self.onmessage=async ({data})=>{
 try{
  await init()
  self.postMessage({ok:true,result:JSON.parse(execute(JSON.stringify(data)))})
 }catch{self.postMessage({ok:false})}
}
`)
