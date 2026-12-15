// Run with cargo install --locked --no-default-features --version '=0.23.0' cargo-audit
// Audit every lock against one fresh RustSec commit. Registry yanks are outside
// this check because their state isn't represented in that commit.
import {mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {root,sha} from './qualification.ts'

type Finding = {advisory:{id:string},package:{name:string,version:string}}
type Report = {
  settings:{ignore:string[],target_arch:string[],target_os:string[],severity:string|null,informational_warnings:string[]}
  database:{'advisory-count':number}
  lockfile:{'dependency-count':number}
  vulnerabilities:{count:number,list:Finding[]}
  warnings:Record<string,Finding[]>
}

function run(cwd:string,...cmd:string[]){
  const result=Bun.spawnSync(cmd,{cwd,env,stdin:'ignore',stderr:'inherit',timeout:180000})
  if(!result.success)throw Error('Failed '+cmd.join(' '))
  return result.stdout.toString().trim()
}

// Use a private directory so project and home audit.toml settings cannot hide
// findings. Also check the effective filters returned by cargo-audit below.
const dir=mkdtempSync(join(tmpdir(),'zweb-rustsec-'))
const env={...Bun.env,CARGO_HOME:dir}
try {
  const locks=run(root,'git','ls-files','--cached','--others','--exclude-standard','-z','Cargo.lock','*/Cargo.lock')
    .split('\0').filter(Boolean).sort()
  if(!locks.includes('backend/Cargo.lock')||!locks.includes('crates/authority/Cargo.lock'))
    throw Error('Missing backend or authority lockfile')
  const version=run(dir,'cargo-audit','--version')
  if(version!=='cargo-audit 0.23.0')throw Error('Expected cargo-audit 0.23.0, got '+version)
  const db=join(dir,'advisory-db')
  run(dir,'cargo-audit','audit','update-db','--db',db)
  console.log(version,'RustSec',run(db,'git','rev-parse','HEAD'))
  const blocking=new Set<string>(),warnings=new Set<string>()
  let failed=false
  for(const lock of locks){
    const bytes=readFileSync(join(root,lock))
    const result=Bun.spawnSync(['cargo-audit','audit','--db',db,'--no-fetch','--no-yanked',
      '--deny','unsound','--json','--file','-'],{cwd:dir,env,stdin:bytes,stderr:'inherit',timeout:60000})
    if(!result.success)failed=true
    const report:Report=JSON.parse(result.stdout.toString())
    const s=report.settings
    if(s.ignore.length||s.target_arch.length||s.target_os.length||s.severity!==null||
      !['notice','unmaintained','unsound'].every(k=>s.informational_warnings.includes(k))||
      !report.database['advisory-count']||!report.lockfile['dependency-count']||
      report.vulnerabilities.count!==report.vulnerabilities.list.length)
      throw Error('Filtered or incomplete audit for '+lock)
    console.log(lock,'sha256',sha(bytes))
    // Cargo resolves optional dependencies even when no build target selects
    // them. Never suppress these. Escalate maintenance warnings on selected code.
    let selected:string[]|undefined
    function selectedPackages(){
      if(!selected){
        const graph=Bun.spawnSync(['cargo','+1.96.0','tree','--locked','--target','all','--all-features',
          '--edges','normal,build,dev','--prefix','none','--format','{p}','--manifest-path',lock.replace(/lock$/,'toml')],
          {cwd:root,stdin:'ignore',stderr:'inherit',timeout:300000})
        if(!graph.success||!graph.stdout.length)throw Error('Incomplete dependency selection for '+lock)
        selected=graph.stdout.toString().split('\n')
      }
      return selected
    }
    // Reject newly activated Chrono code even if a future advisory ID changes.
    if(bytes.includes('name = "chrono"') && selectedPackages().some(line=>line.startsWith('chrono v')))
      throw Error('Unexpected Chrono dependency selected for '+lock)
    function record(kind:string,f:Finding){
      const path=f.package.name+' v'+f.package.version
      const inactive=kind==='unmaintained' && !selectedPackages().some(row=>row===path||row.startsWith(path+' '))
      const block=kind==='vulnerability'||kind==='unsound'||(kind==='unmaintained'&&!inactive)
      const id=f.advisory.id
      if(block)blocking.add(id)
      else warnings.add(id)
      console.log(block?'  BLOCK':inactive?'  LOCK ONLY':'  WARN',id,kind,f.package.name,f.package.version)
    }
    for(const f of report.vulnerabilities.list)record('vulnerability',f)
    for(const [kind,entries] of Object.entries(report.warnings))for(const f of entries)record(kind,f)
  }
  console.log(locks.length,'locks,',blocking.size,'blocking advisory IDs,',warnings.size,'other warning IDs')
  if(failed||blocking.size)throw Error('RustSec audit failed')
} finally {
  rmSync(dir,{recursive:true,force:true})
}
