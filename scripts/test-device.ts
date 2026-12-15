// Only intercepted by Playwright inside a disposable browser. The application
// never publishes a test endpoint or exports a signing handle to the page.
import type {Page} from 'playwright'
import {resolve} from 'node:path'
let code:Promise<string>|undefined
async function client(){
 const b=await Bun.build({entrypoints:[resolve(import.meta.dir,'../apps/console/src/device-keys.ts')],target:'browser',format:'esm'})
 if(!b.success||b.outputs.length!==1)throw Error('Device fixture build failed')
 return b.outputs[0].text()
}
async function fixture(page:Page){
 const url=new URL('/device-test-'+crypto.randomUUID()+'.js',page.url()).href
 const body=await (code??=client())
 await page.route(url,route=>route.fulfill({contentType:'application/javascript',body}),{times:1})
 return url
}
export async function browserProof(page:Page,kind:string,requestId:string,challenge:string,response:{id:string},userId?:string):Promise<{devicePublicKey:string,deviceSignature:string}>{
 const url=await fixture(page)
 return page.evaluate(async ({url,kind,requestId,challenge,response,userId})=>{
  const {createDeviceProof}=await import(url)
  return createDeviceProof(kind,requestId,challenge,response,userId)
 },{url,kind,requestId,challenge,response,userId})
}

// Run only in an extra, empty test profile. No key material crosses the
// browser boundary and the production server never receives these requests.
export async function assertLinkedKeyPersistence(page:Page){
 await page.evaluate(async url=>{
  const keys:typeof import('../apps/console/src/device-keys.ts')=await import(url)
  const random=()=>crypto.getRandomValues(new Uint8Array(32))
  const encode=(bytes:Uint8Array)=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').slice(0,43)
  const id=encode(random()),other=encode(random()),handle=encode(random()),first=encode(random()),second=encode(random())
  const pin='sha256:'+'a'.repeat(64),files=random(),signer=random(),signal=new AbortController().signal
  const denied=async(promise:Promise<unknown>)=>{
   try{await promise}catch{return}
   throw Error('Conflicting key insertion succeeded.')
  }
  if((await keys.signerIds()).size)throw Error('Expected a fresh device.')
  localStorage.setItem('zweb.storage.pin/'+id,pin)
  await denied(keys.installLinkedKeys(id,first,handle,signer,files,'sha256:'+'b'.repeat(64),signal))
  if((await keys.signerIds()).size||keys.storagePin(id)!==pin)throw Error('Storage pin conflict changed local state.')
  await denied(keys.exportStorage(id))
  await keys.installLinkedKeys(id,first,handle,signer,files,null,signal)
  if(keys.storagePin(id)!==pin||(await keys.loginHint(first))?.userHandle!==handle)throw Error('Storage pin or handle was lost.')
  await denied(keys.installLinkedKeys(other,first,handle,signer,files,pin,signal))
  await denied(keys.exportStorage(other))
  if(keys.storagePin(other)!==null)throw Error('Duplicate signer installed a new pin.')
  await denied(keys.installLinkedKeys(id,second,handle,random(),random(),pin,signal))
  if((await keys.signerIds()).size!==1||await keys.exportStorage(id)!==encode(files))throw Error('Previous device keys changed.')
  await keys.installLinkedKeys(id,second,handle,random(),files,pin,signal)
  if((await keys.signerIds()).size!==2||await keys.exportStorage(id)!==encode(files))throw Error('Matching file key could not be retained.')
  const labels=await keys.localSignerFingerprints()
  if(labels.size!==2||[...labels].some(digest=>!/^sha256:[a-f0-9]{64}$/.test(digest)))
   throw Error('Each signer needs a distinct local fingerprint.')
 },await fixture(page))
}
