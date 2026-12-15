import {cpSync,mkdirSync,mkdtempSync,renameSync,rmSync} from 'node:fs'
import {join,resolve} from 'node:path'

if (process.platform!=='darwin') throw Error('Build the macOS application on a Mac.')
const root=resolve(import.meta.dir,'../..')
const build=(...cmd:string[])=>{
  const child=Bun.spawnSync(cmd,{cwd:root,stdout:'inherit',stderr:'inherit',stdin:'ignore'})
  if (!child.success) throw Error(cmd[0]+' failed')
}
build(process.execPath,'run','apps/console/build.ts')
build('cargo','+1.96.0','build','--locked','--release','--manifest-path','backend/Cargo.toml','--bin','web5')
const dist=join(import.meta.dir,'dist')
mkdirSync(dist,{recursive:true})
const temporary=mkdtempSync(join(dist,'build-'))
const bundle=join(temporary,'Zweb.app')
const contents=join(bundle,'Contents')
const bin=join(contents,'MacOS')
const resources=join(contents,'Resources')
try {
  mkdirSync(bin,{recursive:true})
  mkdirSync(join(resources,'apps/console'),{recursive:true})
  cpSync(join(root,'apps/console/dist'),join(resources,'apps/console/dist'),{recursive:true})
  cpSync(join(import.meta.dir,'Zweb.icns'),join(resources,'Zweb.icns'))
  cpSync(join(import.meta.dir,'Info.plist'),join(contents,'Info.plist'))
  cpSync(join(root,'backend/target/release/web5'),join(bin,'zweb-node'))
  // Double-clicks and shell launches can start in an unrelated directory.
  // Its configuration must never silently choose a remote workspace.
  build(process.execPath,'build','--compile','--no-compile-autoload-dotenv','--no-compile-autoload-bunfig',
    'apps/desktop/main.ts','--outfile',join(bin,'Zweb'))
  build('/usr/bin/codesign','--force','--sign','-',join(bin,'zweb-node'))
  build('/usr/bin/codesign','--force','--sign','-',bundle)
  build('/usr/bin/codesign','--verify','--deep','--strict',bundle)
  const output=join(dist,'Zweb.app')
  rmSync(output,{recursive:true,force:true})
  renameSync(bundle,output)
  console.log('Built '+output)
} finally {
  rmSync(temporary,{recursive:true,force:true})
}
