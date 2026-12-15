// Offline review transport. This process accepts only public pins and detached signatures.
import {createPublicKey} from 'node:crypto'
import {lstatSync,mkdirSync,readFileSync,renameSync,rmSync,writeFileSync} from 'node:fs'
import {isAbsolute,join,resolve} from 'node:path'
import {gateChecks,root,sha} from './qualification.ts'
import {verifyReview,type Binding,type Review} from './readiness.ts'

type Context={gate:string,binding:Binding,releaseKey:string,reviewer:string}
type Packet={statement:Buffer,evidence:Buffer,signature:Buffer}
const usage='Expected prepare GATE EVIDENCE REQUEST_DIR TTL_SECONDS or verify|import GATE REQUEST_DIR'
const requireGate=(gate:string)=>{
  if (!Object.hasOwn(gateChecks,gate)) throw Error('Unknown review gate')
}
function fingerprint(pem:string) {
  if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw Error('Expected a public pin')
  const key=createPublicKey(pem)
  if(key.asymmetricKeyType!=='ed25519')throw Error('Expected Ed25519')
  return sha(key.export({type:'spki',format:'der'}))
}
function current(gate:string,release:string):Context {
  requireGate(gate)
  const pins=Bun.env.ZWEB_REVIEW_PINS
  if(!pins || !isAbsolute(pins))throw Error('Supply an absolute ZWEB_REVIEW_PINS directory')
  const releaseKey=readFileSync(join(pins,'release.pem'),'utf8')
  const reviewer=readFileSync(join(pins,gate+'.pem'),'utf8')
  if(fingerprint(releaseKey)===fingerprint(reviewer))throw Error('Reviewer and publisher must differ')
  const r=Bun.spawnSync([process.execPath,'--no-env-file','scripts/readiness.ts','--require-qualification','--json'],
    {cwd:root,stdin:'ignore',env:{...process.env,WEB5_RELEASE_DIR:release}})
  if(!r.success)throw Error('Clean current release qualification required')
  const summary=JSON.parse(r.stdout.toString())
  if(summary.profile!=='zweb.readiness/1'||summary.qualification!=='passed'||summary.signed!==true)
    throw Error('A verified signed image manifest is required')
  return {gate,binding:summary.binding,releaseKey,reviewer}
}

export function request(gate:string,binding:Binding,evidence:Buffer,issued:number,ttl:number) {
  requireGate(gate)
  if(!evidence.length || !Number.isSafeInteger(ttl)||ttl<1||ttl>30*86400)
    throw Error('Supply nonempty evidence and a validity in seconds up to 30 days')
  const draft:Review={profile:'zweb.review/1',gate,...binding,evidence:sha(evidence),issued,
    expires:issued+ttl,decision:'approved'}
  return Buffer.from(JSON.stringify(draft,null,2)+'\n')
}

export function checkPacket(context:Context,packet:Packet,now:number) {
  const {gate,binding,releaseKey,reviewer}=context
  const {statement,signature,evidence}=packet
  requireGate(gate)
  if(signature.length!==64||!verifyReview(gate,binding,releaseKey,reviewer,statement,signature,evidence,now))
    throw Error('Review does not verify against the current release, pin, evidence and time')
  // Only the exact draft format produced here can be imported through this tool.
  const {issued,expires}=JSON.parse(statement.toString())
  if(!statement.equals(request(gate,binding,evidence,issued,expires-issued)))
    throw Error('Unexpected statement format')
}
const privateFile={mode:0o600,flag:'wx'} as const
export function install(context:Context,packet:Packet,now:number,release:string){
  checkPacket(context,packet,now)
  const dir=join(release,'reviews')
  mkdirSync(dir,{recursive:true,mode:0o700})
  const stat=lstatSync(dir)
  if(!stat.isDirectory()||(stat.mode&0o077))throw Error('Expected a private reviews directory')
  const base=join(dir,context.gate)
  const lock=base+'.import'
  mkdirSync(lock,{mode:0o700})
  try{
    // Rename the signature last. A partial update never validates a mixed set.
    const parts={evidence:packet.evidence,json:packet.statement,sig:packet.signature}
    for(const [name,data] of Object.entries(parts))writeFileSync(join(lock,name),data,privateFile)
    for(const name of Object.keys(parts))renameSync(join(lock,name),base+'.'+name)
  }finally{rmSync(lock,{recursive:true,force:true})}
}
function main(){
  const [action,gate,file,destination,ttl,...extra]=Bun.argv.slice(2)
  if(!gate||!file||extra.length||!(action==='prepare'?destination&&/^[1-9][0-9]*$/.test(ttl):
    (action==='verify'||action==='import')&&destination===undefined))throw Error(usage)
  const release=resolve(root,Bun.env.WEB5_RELEASE_DIR||'.local/release')
  const context=current(gate,release)
  const now=Math.floor(Date.now()/1000)
  if(action==='prepare'){
    const evidence=readFileSync(file)
    const bytes=request(gate,context.binding,evidence,now,Number(ttl))
    mkdirSync(destination,{mode:0o700})
    writeFileSync(join(destination,gate+'.evidence'),evidence,privateFile)
    writeFileSync(join(destination,gate+'.json'),bytes,privateFile)
    console.log('Unsigned draft for independent review',gate,'SHA256',sha(bytes))
    return
  }
  const path=join(file,gate)
  const packet={statement:readFileSync(path+'.json'),signature:readFileSync(path+'.sig'),evidence:readFileSync(path+'.evidence')}
  if(action==='import')install(context,packet,now,release)
  else checkPacket(context,packet,now)
  console.log(action==='import'?'Imported':'Verified',gate,'statement SHA256',sha(packet.statement))
}
if(import.meta.main){
  try{main()}catch(error){
    console.error(error instanceof SyntaxError?'Malformed review input':error instanceof Error?error.message:'Review failed')
    process.exitCode=1
  }
}
