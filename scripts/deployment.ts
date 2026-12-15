// Read-only deployment checks. Only the qualification subcommand builds an image.
import {readFileSync,readdirSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {root,sha} from './qualification.ts'
import assert from 'node:assert/strict'

const path=join(root,'.local/qualification/image-id')
const imageId=/^sha256:[a-f0-9]{64}$/
function docker(...args:string[]){
  const p=Bun.spawnSync(['docker',...args],{cwd:root,stdin:'ignore',timeout:1200000})
  if(!p.success)throw Error('Docker '+args[0]+' failed: '+p.stderr.toString().slice(-600))
  return p.stdout.toString().trim()
}
export function compareAssets(lines:string,expected:string[]){
  const installed=lines.trim().split('\n').sort()
  assert(expected.length>0 && expected.length===installed.length && expected.slice().sort().every((v,i)=>installed[i]===v),
    'Installed browser files differ from the qualified build')
}
function checkRuntime(cmd:string[]){
  const actual=JSON.parse(docker(...cmd,'zweb-node','runtime'))
  assert.equal(actual.runtime,readFileSync(join(root,'backend/runtime.digest'),'utf8').trim())
}
function checkAssets(cmd:string[]){
  const dir='apps/console/dist'
  const assets=readdirSync(join(root,dir),{recursive:true,withFileTypes:true}).filter(e=>e.isFile()).map(e=>{
    const file=join(e.parentPath,e.name).slice(root.length+1)
    return sha(readFileSync(join(root,file)))+'  '+file
  })
  compareAssets(docker(...cmd,'find',dir,'-type','f','-exec','sha256sum','{}','+'),assets)
}
// After a restart HTTP can respond before Docker has run the first health check.
// Only wait for that transition. A different image or writable root fails at once.
export function waitForHealth(state:()=>string,id:string,name:string,wait=()=>Bun.sleepSync(500)){
  for(let attempt=0;attempt<=120;attempt++){
    const current=state()
    if(current===id+' healthy true')return
    assert.equal(current,id+' starting true',name+' image, health or read-only root mismatch')
    if(attempt<120)wait()
  }
  throw Error(name+' did not become healthy within 60 seconds')
}
export function installed(id:string){
  assert(imageId.test(id))
  for(const name of ['web','custody','witness']){
    const container=docker('compose','ps','-q',name)
    assert(/^[0-9a-f]{12,64}$/.test(container),'Expected one running '+name)
    const state=()=>docker('inspect','--format','{{.Image}} {{.State.Health.Status}} {{.HostConfig.ReadonlyRootfs}}',container)
    waitForHealth(state,id,name)
    checkRuntime(['exec',container])
    if(name==='web')checkAssets(['exec',container])
    assert.equal(state(),id+' healthy true')
    assert.equal(docker('compose','ps','-q',name),container)
  }
}
if(import.meta.main){
  const mode=Bun.argv[2]
  if(mode==='qualify'){
    docker('compose','--env-file','/dev/null','build','web')
    const id=docker('image','inspect','--format','{{.Id}}','zweb-node:local')
    assert(imageId.test(id))
    const cmd=['run','--rm','--network','none','--read-only',id]
    checkRuntime(cmd)
    checkAssets(cmd)
    writeFileSync(path,id,{mode:0o600})
    console.log(id)
  }else if(mode==='check'){
    const id=readFileSync(path,'utf8').trim()
    installed(id)
    console.log('Installed wallet, signer and witness match the qualified image and runtime. Wallet assets match.',id)
  }else throw Error('Expected qualify or check')
}
