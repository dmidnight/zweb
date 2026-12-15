import assert from 'node:assert/strict'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

const files=['-f','compose.yaml','-f','compose.zakura.yaml']
function docker(args:string[], expectFailure=false){
  const result=Bun.spawnSync(['docker',...args],{cwd:join(import.meta.dir,'..'),timeout:180000,stdin:'ignore'})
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

function isolatedTest(){
  const dir=mkdtempSync(join(tmpdir(),'zakura-'))
  const override=join(dir,'test.yaml')
  const project='zakuratest'+crypto.randomUUID().replaceAll('-','')
  const stack=['compose','--env-file','/dev/null','-p',project,...files,'-f',override]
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
    const refusal=docker([...stack,'run','--rm','--no-deps','-T','web','zweb-node','zcash-tip'],true)
    assert.match(refusal,/Zcash node mainnet not synchronized/)
    console.log('Isolated Zakura RPC passed. No published ports, anonymous access or acceptance of an unsynced tip.')
  }finally{
    docker([...stack,'down','--volumes'])
    rmSync(dir,{recursive:true,force:true})
  }
}
if(Bun.argv[2]==='test')isolatedTest()
else if(Bun.argv[2]==='status')console.log(JSON.stringify(status(['compose',...files]),null,2))
else throw Error('Expected status or test')
