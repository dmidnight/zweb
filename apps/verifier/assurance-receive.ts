// Standalone recheck of the narrow checker certificate using only the
// receiver's own request, runtime, trusted key pin and signed data file.
// No dependency on a prover, wallet database, signer or network.
import {createHash} from 'node:crypto'
import {validKey,verifyJwk} from '../../packages/pq/index.ts'
import {readFileSync,statSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import type {FragmentRequest} from '../../packages/designer/fragment.ts'
import {checkProof} from '../../packages/designer/fragment.ts'
import {runtime} from '../../packages/designer/runtime.ts'

function canonical(v:unknown):unknown{
  if(Array.isArray(v))return v.map(canonical)
  if(!v||typeof v!=='object')return v
  return Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,val])=>[k,canonical(val)]))
}
const bytes=(v:unknown)=>Buffer.from(JSON.stringify(canonical(v)))
const hash=(v:unknown)=>'sha256:'+createHash('sha256').update(bytes(v)).digest('hex')
function read<T>(path:string):T{
  const info=statSync(path)
  if(!info.isFile()||info.size>2*1024*1024)throw Error('Unsafe or oversized proof input')
  return JSON.parse(readFileSync(path,'utf8'))
}
type Report={body:{request:string,result:string,premises:string,proof?:unknown},signature:string,publicKey:JsonWebKey}
export function receive(request:FragmentRequest,report:Report,pin:string){
  const {body,signature,publicKey}=report
  if(!validKey(publicKey)||Object.keys(publicKey).length!==3||hash(publicKey)!==pin)
    throw Error('Untrusted checker')
  if(body.request!==hash(request)||body.result!=='pass'||body.premises!=='sat')
    throw Error('Check does not cover the receiver request')
  if(!verifyJwk(publicKey,bytes(body),signature))
    throw Error('Checker signature is invalid')
  checkProof(request,body.proof)
  if(!request.scope)throw Error('Missing scope')
  return {verified:request.scope.profile,statements:request.scope.statements,runtime,checker:pin,
    limits:'Scope certificate only. Publication and independent reviewer authorization must be checked separately.'}
}
if(import.meta.main){
  try{
    const [request,result,pin,...extra]=process.argv.slice(2)
    if(!pin||extra.length)throw Error('Usage: bun apps/verifier/assurance-receive.ts request.json report.json sha256:<checker fingerprint>')
    const probe=Bun.spawnSync([process.execPath,fileURLToPath(new URL('../../scripts/fingerprint.ts',import.meta.url)),'--check'],{timeout:10000})
    if(probe.exitCode!==0)throw Error('Runtime fingerprint mismatch')
    console.log(JSON.stringify(receive(read(request),read(result),pin)))
  }catch(e){console.error(e instanceof Error?e.message:String(e));process.exitCode=1}
}
