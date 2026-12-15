// OpenSSL is only invoked by an offline publisher with a configured private key.
import {publicPin,verifySignature} from './release-signature.ts'
import {readFileSync,readdirSync,writeFileSync,mkdirSync,lstatSync,existsSync,mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {verifyIfWatch} from './verify-if-watch.ts'
import {verifyPostcard} from '../crates/treasury/verify-postcard.ts'
import {assess} from './readiness.ts'
import {source} from './qualification.ts'
import {resolve,join} from 'node:path'

const root=resolve(import.meta.dir,'..')
const vaultCrates=['treasury','treasury-wallet','treasury-observer'].map(name=>({
  dir:'crates/'+name, binary:'crates/'+name+'/target/release/zweb-'+name
}))
const crates=[...vaultCrates.map(c=>c.dir),'crates/authority','crates/device-signature','crates/signature','crates/kem','crates/identity','crates/discovery','crates/proofs','backend','apps/audit','apps/orchard']
const digest=(bytes:Uint8Array|string)=>new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
const read=(p:string)=>readFileSync(resolve(root,p))
function run(...cmd:string[]){
  const result=Bun.spawnSync(cmd,{cwd:root,stdin:'ignore'})
  if(!result.success)throw Error(cmd[0]+' failed')
  return result.stdout.toString().trim()
}
function list(dir:string):string[]{
  return readdirSync(join(root,dir),{withFileTypes:true}).flatMap(entry=>{
    if(entry.name.startsWith('.')||['node_modules','target','pkg'].includes(entry.name))return []
    const path=dir+'/'+entry.name
    if(entry.isSymbolicLink())throw Error('Symlink inside release inputs')
    if(entry.isDirectory())return list(path)
    return /(?:\.(?:js|wasm|tsx?|woff2?|css|html|webmanifest|json|svg|rs|sh|sql|toml|lock|smt2|lean|yml|digest|jsonl|icns|plist)|Dockerfile)$/.test(path)?[path]:[]
  })
}
function files(paths:string[]){
  return paths.sort().map(name=>({name,digest:{sha256:digest(read(name))}}))
}
type Crate={name:string,version:string,source?:string,checksum?:string}
type Component={type:'library','bom-ref':string,name:string,version:string,purl:string,hashes?:{alg:string,content:string}[],externalReferences?:{type:'vcs',url:string}[]}
// The official zcash_primitives-0.32.0 release includes the NU8-aware PCZT.
// A Git revision is provenance, not the SHA-256 of a registry archive.
const zcashRev='99b07e291458c3c94e836471d707838632e8d620'
const zcashRepo='https://github.com/zcash/librustzcash.git'
const zcashSource='git+'+zcashRepo+'?rev='+zcashRev+'#'+zcashRev
function inventory(){
  const entries=new Map<string,Component>()
  const watch=verifyIfWatch()
  entries.set(watch.purl,watch)
  const postcard=verifyPostcard()
  entries.set(postcard.purl,postcard)
  function add(kind:'cargo'|'npm',name:string,version:string,alg:string,content:string){
    if(!name||!version||!/^[a-f0-9]+$/.test(content))throw Error('Invalid dependency record')
    const purl='pkg:'+kind+'/'+name.replace('@','%40')+'@'+version
    const prior=entries.get(purl)
    if(prior&&prior.hashes?.[0]?.content!==content)throw Error('Conflicting integrity for '+purl)
    entries.set(purl,{type:'library','bom-ref':purl,name,version,purl,hashes:[{alg,content}]})
  }
  for(const {dir,binary} of vaultCrates){
    const {name,version}=(Bun.TOML.parse(read(dir+'/Cargo.toml').toString()) as {package:Crate}).package
    add('cargo',name,version,'SHA-256',digest(read(binary)))
  }
  for(const dir of crates){
    const lock=Bun.TOML.parse(read(dir+'/Cargo.lock').toString()) as {package:Crate[]}
    for(const c of lock.package){
      if(!c.source)continue
      if(c.source===zcashSource&&vaultCrates.some(crate=>crate.dir===dir)){
        const {name,version}=c
        const vcs='git+'+zcashRepo+'@'+zcashRev
        const purl='pkg:cargo/'+name+'@'+version+'?vcs_url='+encodeURIComponent(vcs)
        entries.set(purl,{type:'library','bom-ref':purl,name,version,purl,
          externalReferences:[{type:'vcs',url:'https://github.com/zcash/librustzcash/tree/'+zcashRev}]})
        continue
      }
      if(!c.source.startsWith('registry+')||!c.checksum||c.checksum.length!==64)throw Error('Unsupported crate source '+c.name)
      add('cargo',c.name,c.version,'SHA-256',c.checksum)
    }
  }
  const bun=Bun.JSONC.parse(read('bun.lock').toString()) as {packages:Record<string,[string,...unknown[]]>}
  for(const row of Object.values(bun.packages)){
    const key=row[0],sep=key.lastIndexOf('@')
    const version=key.slice(sep+1)
    if(version.startsWith('workspace:'))continue
    const sri=String(row.at(-1))
    const sum=Buffer.from(sri.slice(7),'base64')
    if(sep<1||!sri.startsWith('sha512-')||sum.length!==64)throw Error('Unsupported Bun source '+key)
    add('npm',key.slice(0,sep),version,'SHA-512',sum.toString('hex'))
  }
  return JSON.stringify({bomFormat:'CycloneDX',specVersion:'1.5',version:1,
    components:[...entries.keys()].sort().map(id=>entries.get(id))},null,2)+'\n'
}
function paths(){
  const inputs=files(['LICENSE','CONTRIBUTING.md','SECURITY.md','docs/zcash-review.md','package.json','bun.lock','compose.yaml','compose.node.yaml','compose.zec.yaml','compose.zakura.yaml','compose.zebra-external.yaml','compose.age.yaml','compose.vaults.yaml','compose.observer.yaml','Dockerfile','.dockerignore',
    'docs/did-wallet.md','docs/pairing.md','docs/resource-leases.md',
    ...['tsconfig.json','bunfig.toml'].filter(name=>existsSync(resolve(root,name))),
    ...[...vaultCrates.map(c=>c.dir),'backend','crates/authority','crates/device-signature','crates/signature','crates/kem','crates/identity','crates/discovery','crates/proofs','apps','packages','contracts','db','formal','examples','scripts','tools','.github/workflows']
      .filter(dir=>existsSync(resolve(root,dir))).flatMap(list).filter(p=>!p.includes('/dist/'))])
  const binaries=[...['authority','pay','agent','credential','seal','governance','update'].map(name=>'crates/authority/target/release/zweb-'+name),...vaultCrates.map(c=>c.binary),'crates/proofs/target/release/zweb-proofs','backend/target/release/web5','apps/audit/target/release/web5-audit','apps/orchard/target/release/web5-orchard','apps/orchard/target/release/import-ivk']
  const output=files([...list('apps/console/dist'),...binaries])
  for(const file of ['index.html','wallet-worker.js','manifest.webmanifest'])
    if(!output.some(row=>row.name==='apps/console/dist/'+file))throw Error('Build the console first')
  return {inputs,output}
}
function buildEvidence(image?:string){
  if(image && !/^sha256:[a-f0-9]{64}$/.test(image))throw Error('Expected an OCI image ID')
  const sbom=inventory()
  const manifest={
    profile:'web5.build-evidence/2',
    commit:run('git','rev-parse','HEAD'),
    dirty:!!run('git','status','--porcelain'),
    build:{bun:Bun.version,cargo:run('cargo','+1.96.0','--version'),rustc:run('rustc','+1.96.0','--version'),platform:process.platform,arch:process.arch},
    ...paths(),inventory:{name:'sbom.cdx.json',digest:{sha256:digest(sbom)}},
    ...(image?{imageId:image}:{})
  }
  return {sbom,bytes:Buffer.from(JSON.stringify(manifest,null,2)+'\n')}
}
export function signManifest(path:string,bytes:Buffer){
  const file=resolve(root,path)
  const stat=lstatSync(file)
  if(!stat.isFile()||stat.mode&0o077||stat.uid!==process.getuid?.())
    throw Error('Expected owner-only signing key file')
  const openssl=Bun.which('openssl')
  if(!openssl)throw Error('Signing requires OpenSSL 3.5+ with ML-DSA-65')
  const runSigner=(...args:string[])=>{
    const result=Bun.spawnSync([openssl,...args],{stdin:'ignore',stderr:'ignore',timeout:30000})
    if(!result.success)throw Error('OpenSSL ML-DSA-65 signing operation failed')
    return result.stdout
  }
  const signer=publicPin(runSigner('pkey','-in',file,'-passin','pass:','-pubout').toString())
  // OpenSSL's one-shot ML-DSA operation needs a sized input file. The key
  // remains with OpenSSL, and no manifest is published until verified here.
  const work=mkdtempSync(join(tmpdir(),'zweb-sign-'))
  try{
    const input=join(work,'manifest.json')
    writeFileSync(input,bytes,{mode:0o600,flag:'wx'})
    const signature=runSigner('pkeyutl','-sign','-rawin','-inkey',file,'-passin','pass:','-in',input)
    if(!verifySignature(signer,bytes,signature))throw Error('Publisher signature did not verify')
    return signature
  }finally{rmSync(work,{recursive:true,force:true})}
}
function main(){
  const [command='build',argument]=Bun.argv.slice(2)
  const dir=resolve(root,Bun.env.WEB5_RELEASE_DIR||'.local/release')
  const path=join(dir,'manifest.json')
  const out=join(root,'.local/qualification')
  const image=read(join(out,'image-id')).toString().trim()
  if(!/^sha256:[0-9a-f]{64}$/.test(image))throw Error('Missing qualified image')
  const snapshot=buildEvidence(image)
  const commitment='Candidate SHA256 '+digest(snapshot.bytes)+'\n'
  if(command==='snapshot'){
    console.log(commitment.trim())
    return
  }
  const report=read(join(out,'report.json'))
  const qualification=JSON.parse(report.toString())
  if(assess(source(),qualification).state!=='passed')throw Error('Expected clean current release qualification')
  if(qualification.checks.at(-1)?.logDigest!==digest(Buffer.from(commitment)))
    throw Error('Candidate files, image or toolchain changed since qualification')
  for(const check of qualification.checks){
    if(check.logDigest!==digest(read(join(out,check.name+'.log'))))throw Error('Qualification log mismatch: '+check.name)
  }
  const sbom=snapshot.sbom
  const bytes=Buffer.from(JSON.stringify({...JSON.parse(snapshot.bytes.toString()),report:digest(report)},null,2)+'\n')
  if(command==='verify'){
    if(!argument)throw Error('Supply trusted ML-DSA-65 public PEM path')
    const signer=publicPin(read(argument).toString())
    if(!bytes.equals(read(path))||!read(join(dir,'sbom.cdx.json')).equals(Buffer.from(sbom))||
      (Bun.argv[4] && Bun.argv[4]!==digest(bytes)))throw Error('Manifest or inventory mismatch')
    if(!verifySignature(signer,bytes,read(path+'.sig')))throw Error('Invalid signature')
    console.log('Verified qualified image, artifacts, inventory and signed manifest',image)
    return
  }
  if(command!=='build'||argument!==image)throw Error('Supply the exact qualified OCI image ID')
  if(existsSync(path+'.sig')&&read(path+'.sig').length)throw Error('Refusing to overwrite signed evidence. Use a new WEB5_RELEASE_DIR.')
  const pem=Bun.env.WEB5_RELEASE_SIGNING_KEY_FILE
  const signature=pem?signManifest(pem,bytes):undefined
  mkdirSync(dir,{recursive:true,mode:0o700})
  writeFileSync(join(dir,'sbom.cdx.json'),sbom)
  writeFileSync(path,bytes)
  writeFileSync(path+'.sig',signature??'')
  console.log(signature?'Signed':'Unsigned','manifest SHA256',digest(bytes))
}
if(import.meta.main)main()
