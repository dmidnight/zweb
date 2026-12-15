import assert from 'node:assert/strict'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

const files=['-f','compose.yaml','-f','compose.zakura.yaml']
function docker(args:string[], expectFailure=false){
  const result=Bun.spawnSync(['docker',...args],{cwd:join(import.meta.dir,'..'),timeout:270000,stdin:'ignore'})
  const output=result.stdout.toString().trim()
  if(result.success===expectFailure)throw Error(result.stderr.toString()||'Unexpected Docker command status')
  return expectFailure ? output+' '+result.stderr.toString() : output
}
// Keep authentication within the node container, off argv and out of stdout.
function status(stack:string[]){
  function rpc(method:'getblockchaininfo'|'getpeerinfo'){
    const body=JSON.stringify({jsonrpc:'2.0',id:1,params:[],method})
    const raw=docker([...stack,'exec','-T','zakura','sh','-ec',
      `printf 'user = "%s"\\n' "$(cat /rpc/.cookie)" | curl --config - -fsS --max-time 8 -H 'Content-Type: application/json' -d "$1" http://127.0.0.1:8232`,'rpc',body])
    const response=JSON.parse(raw)
    assert(!response.error && response.id===1)
    return response.result
  }
  const chain=rpc('getblockchaininfo')
  const peers=rpc('getpeerinfo')
  assert(chain.chain==='main' && Number.isSafeInteger(chain.blocks) && Array.isArray(peers))
  return {network:chain.chain,blocks:chain.blocks,estimatedHeight:chain.estimatedheight,peers:peers.length,
    supportedThrough:3728739,branch:chain.consensus?.chaintip}
}

// On recreation Compose can omit either wallet bridge. Only restore a link
// from the corresponding single-network service in this Compose project.
function ensureBridge(stack:string[],peer:'db'|'zakura'){
  function service(name:string){
    const id=docker([...stack,'ps','-a','-q',name])
    assert.match(id,/^[0-9a-f]{12,64}$/, 'Expected one running '+name)
    const project=docker(['inspect','--format','{{index .Config.Labels "com.docker.compose.project"}}',id])
    assert.match(project,/^[a-z0-9][a-z0-9_-]*$/)
    return {id,project}
  }
  function networks(id:string):Record<string,{NetworkID:string}>{
    return JSON.parse(docker(['inspect','--format','{{json .NetworkSettings.Networks}}',id]))
  }
  const anchor=service(peer), web=service('web')
  assert.equal(web.project,anchor.project)
  const bridge=peer==='db'?'default':'zakura-rpc'
  const name=anchor.project+'_'+bridge
  const links=networks(anchor.id)
  assert.deepEqual(Object.keys(links),[name])
  const network=links[name].NetworkID
  assert.match(network,/^[0-9a-f]{64}$/)
  const labels=JSON.parse(docker(['network','inspect','--format','{{json .Labels}}',network]))
  assert.equal(labels['com.docker.compose.project'],anchor.project)
  assert.equal(labels['com.docker.compose.network'],bridge)
  const missing=!networks(web.id)[name]
  if(missing){
    docker(['network','connect',network,web.id])
    console.log('Restored wallet connection to '+bridge+'.')
  }
  assert.equal(networks(web.id)[name]?.NetworkID,network)
  return {missing,web}
}

function verifyWallet(stack:string[]){
  const {missing,web}=ensureBridge(stack,'zakura')
  // The wallet's actual cookie, DNS and RPC path must work even during sync.
  const probe=Bun.spawnSync(['docker','exec',web.id,'zweb-node','zcash-tip'],{timeout:30000,stdin:'ignore'})
  if(probe.success){
    const {height}=JSON.parse(probe.stdout.toString())
    assert(Number.isSafeInteger(height)&&height>0)
    console.log('Wallet verified the mainnet tip at block '+height+'.')
  }else{
    assert(probe.exitCode===1 && probe.stderr.toString().trim()==='Zcash node mainnet not synchronized',
      'Wallet could not verify Zakura RPC. Check the private network, cookie mount and node status.')
    console.log('Wallet reached Zakura. Payment verification remains blocked until the mainnet tip passes.')
  }
  return {missing,synced:probe.success}
}

function waitForStack(stack:string[]){
  const {missing,web}=ensureBridge(stack,'db')
  if(missing)docker(['restart',web.id])
  docker([...stack,'up','-d','--no-build','--no-recreate','--no-deps','--wait','--wait-timeout','240','web','db','zakura','custody','witness'])
}

function up(){
  const stack=['compose','-f','compose.yaml','-f','compose.node.yaml','-f','compose.zakura.yaml']
  const start=Bun.spawnSync(['docker',...stack,'up','-d','--build'],{
    cwd:join(import.meta.dir,'..'),stdin:'ignore',stdout:'inherit',stderr:'inherit'})
  assert(start.success,'Compose startup failed')
  waitForStack(stack)
  verifyWallet(stack)
}

function isolatedTest(){
  const dir=mkdtempSync(join(tmpdir(),'zakura-'))
  const override=join(dir,'test.yaml')
  const project='zakuratest'+crypto.randomUUID().replaceAll('-','')
  const stack=['compose','--env-file','/dev/null','-p',project,...files,'-f',override]
  process.env.PORT="0"
  writeFileSync(override,`networks:
  zakura-rpc:
    internal: true
  default:
    internal: true
services:
  zakura:
    restart: "no"
    healthcheck:
      interval: 3s
`)
  try{
    docker([...stack,'up','--no-build','--wait','--wait-timeout','100','-d','zakura'])
    const id=docker([...stack,'ps','-q','zakura'])
    assert.deepEqual(JSON.parse(docker(['inspect','--format','{{json .HostConfig.PortBindings}}',id]))??{}, {})
    assert.equal(status(stack).peers,0)
    docker([...stack,'exec','-T','zakura','curl','-fsS','--max-time','5','-H','Content-Type: application/json','-d',
      '{"jsonrpc":"2.0","id":1,"method":"getinfo","params":[]}','http://127.0.0.1:8232'],true)
    docker([...stack,'up','--no-build','-d','web'])
    waitForStack(stack)
    verifyWallet(stack)
    const web=docker([...stack,'ps','-q','web'])
    docker(['network','disconnect',project+'_default',web])
    waitForStack(stack)
    assert.equal(ensureBridge(stack,'db').missing,false)
    docker(['network','disconnect',project+'_zakura-rpc',web])
    assert.deepEqual(verifyWallet(stack),{missing:true,synced:false})
    assert.deepEqual(verifyWallet(stack),{missing:false,synced:false})
    console.log('Isolated Zakura RPC passed. No published ports, anonymous access or acceptance of an unsynced tip.')
  }finally{
    docker([...stack,'down','--volumes'])
    rmSync(dir,{recursive:true,force:true})
  }
}
if(Bun.argv[2]==='test')isolatedTest()
else if(Bun.argv[2]==='status')console.log(JSON.stringify(status(['compose',...files]),null,2))
else if(Bun.argv[2]==='up')up()
else throw Error('Expected up, status or test')
