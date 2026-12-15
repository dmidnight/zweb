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
export async function browserProof(page:Page,kind:string,requestId:string,challenge:string,response:{id:string},userId?:string):Promise<{devicePublicKey:string,deviceSignature:string}>{
 const url=new URL('/device-test-'+crypto.randomUUID()+'.js',page.url()).href
 const body=await (code??=client())
 await page.route(url,route=>route.fulfill({contentType:'application/javascript',body}),{times:1})
 return page.evaluate(async ({url,kind,requestId,challenge,response,userId})=>{
  const {createDeviceProof}=await import(url)
  return createDeviceProof(kind,requestId,challenge,response,userId)
 },{url,kind,requestId,challenge,response,userId})
}
