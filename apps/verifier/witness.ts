// Standalone Bun countersignature verification. Validate the service
// journal independently before trusting any of its contents.
import {createHash,createPublicKey,verify} from 'node:crypto'
import {readFileSync} from 'node:fs'


function sorted(v:unknown):unknown{
  if(!v||typeof v!=='object')return v
  if(Array.isArray(v))return v.map(sorted)
  return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted((v as Record<string,unknown>)[k])]))
}
export const canonical=(v:unknown)=>Buffer.from(JSON.stringify(sorted(v)))
const sha=(bytes:Uint8Array)=>createHash('sha256').update(bytes).digest()
export const fingerprint=(v:unknown)=>'sha256:'+sha(canonical(v)).toString('hex')
function tree(hashes:Buffer[],start:number,end:number):Buffer{
  if(end===start)return sha(Buffer.alloc(0))
  if(end-start===1)return hashes[start]
  const mid=start+2**Math.floor(Math.log2(end-start-1))
  return sha(Buffer.concat([Buffer.of(1),tree(hashes,start,mid),tree(hashes,mid,end)]))
}
export function treeRoot(book:{realm:string,events:{digest:string}[]}){
  const leaves=book.events.map(({digest},index)=>sha(Buffer.concat([Buffer.of(0),canonical({realm:book.realm,index,digest})])))
  return 'sha256:'+tree(leaves,0,leaves.length).toString('hex')
}
export function verifyWitness(book:{realm:string,events:{digest:string,body:{signingKid?:string}}[],head:string,publicKey:unknown,witness?:{body:Record<string, unknown>,signature:string,publicKey:import('node:crypto').JsonWebKey}},pin:string,expectedHead?:string){
  const {body,signature,publicKey}=book.witness??{}
  if(!pin||publicKey?.kty!=='OKP'||publicKey?.crv!=='Ed25519'||publicKey.d||fingerprint(publicKey)!==pin)
    throw Error('Untrusted witness key')
  if(body?.type!=='web5.witness.v1'||!verify(null,canonical(body),createPublicKey({format:'jwk',key:publicKey}),Buffer.from(signature!,'base64url')))
    throw Error('Invalid witness signature')
  if(!book.events.length||book.realm!==body.realm||book.events.length!==body.count||book.head!==body.head||
      book.events.at(-1)!.digest!==body.head||body.root!==treeRoot(book)||body.authority!==fingerprint(book.publicKey)||
      body.signer!==(book.events.at(-1)!.body.signingKid??body.authority))throw Error('History differs from witnessed checkpoint')
  if(expectedHead&&expectedHead!==body.head)throw Error('Stale witnessed checkpoint')
  return true
}

if(import.meta.main){
  try{
    const [file,pin,expectedHead]=process.argv.slice(2)
    if(!file||!pin)throw Error('Usage: bun apps/verifier/witness.ts export.json sha256:pin [sha256:head]')
    const book=JSON.parse(readFileSync(file,'utf8'))
    verifyWitness(book,pin,expectedHead)
    console.log(JSON.stringify({witness:'verified',head:book.head,freshness:expectedHead?'matched':'unknown',
      scope:'Countersignature over event digests only. Run the journal and passkey checks separately.'}))
  }catch(e){console.error(String(e instanceof Error ? e.message : e));process.exitCode=1}
}
