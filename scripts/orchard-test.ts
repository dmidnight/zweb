// An isolated Docker project with a public test-only incoming key.
// Neither container connects to Zebra or a wallet.
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join, resolve} from 'node:path'
import assert from 'node:assert/strict'
import note from '../apps/orchard/tests/note.json'

const root=resolve(import.meta.dir,'..')
const dir=mkdtempSync(join(tmpdir(),'ironwood-ipc-'))
const project='ironwood'+crypto.randomUUID().replaceAll('-','')
const ivk=join(dir,'fixture.ivk')
const env:Record<string,string|undefined>={PATH:Bun.env.PATH,HOME:Bun.env.HOME,DOCKER_HOST:Bun.env.DOCKER_HOST,
  WEB5_ZEC_ZATS:note.amount,WEB5_ORCHARD_IVK_FILE:ivk,WEB5_ZEBRA_NETWORK:project,WEB5_ZEBRA_COOKIE_VOLUME:project}
function run(args:string[],input?:object):string{
  const result=Bun.spawnSync(['docker',...args],{cwd:root,env,
    stdin:input?Buffer.from(JSON.stringify(input)):'ignore',stdout:input?'pipe':'inherit',stderr:'inherit',timeout:900000})
  if(!result.success)throw Error('Docker command failed: '+args[0])
  return result.stdout?.toString().trim()??''
}
const compose=(...args:string[])=>run(['compose','--env-file','/dev/null','-p',project,'-f','compose.yaml','-f','compose.zec.yaml','-f','compose.zebra-external.yaml',...args])
const client=['run','--rm','-i','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
  '-v',project+'_orchardipc:/orchard:ro','-e','WEB5_ORCHARD_SOCKET=/orchard/receiver.sock','web5-orchard:local']
const query=(input:object):unknown=>JSON.parse(run([...client,'web5-orchard','query'],input))
const cleanup:Array<()=>string>=[]
try{
  // The isolated directory stays private. Only the receiver has a key mount.
  writeFileSync(ivk,'00'.repeat(32)+'01'+'00'.repeat(31),{mode:0o444})
  run(['network','create','--internal',project])
  cleanup.unshift(()=>run(['network','rm',project]))
  run(['volume','create',project])
  cleanup.unshift(()=>run(['volume','rm',project]))
  cleanup.unshift(()=>compose('down','--volumes'))
  compose('up','-d','--wait','--build','--wait-timeout','180','orchard')
  run([...client,'sh','-ec','test ! -e /run/issuer.ivk && ! command -v node && web5-orchard check'])
  const {address,...proof}=note
  const request={op:'verify',...proof}
  assert.deepEqual(query({op:'address',index:proof.index}),{address})
  assert.deepEqual(query(request),{verified:true,address})
  assert.equal(query({...request,index:'01'.repeat(11)}),null)
  assert.equal(query({...request,amount:'1'}),null)
  assert.equal(query({...request,txid:'00'.repeat(32)}),null)
  console.log('Rust Ironwood IPC passed. The keyless client matched the encrypted note and rejected substituted payment details.')
}finally{
  for(const action of cleanup)try{action()}catch{process.exitCode=1}
  rmSync(dir,{recursive:true,force:true})
}
