// Acceptance-only fixtures. Serve the real built client from unrelated static
// origins without issuing a cookie, parsing an API call or starting a wallet.
import assert from 'node:assert/strict'
import {readdir} from 'node:fs/promises'
import {join} from 'node:path'
import type {Browser,Page} from 'playwright'

export async function client(){
  const root=join(import.meta.dir,'../apps/console/dist')
  const assets=new Map<string,Blob>()
  for(const path of await readdir(root,{recursive:true,withFileTypes:true})){
    if(!path.isFile())continue
    const file=join(path.parentPath,path.name)
    const asset=Bun.file(file)
    assets.set(file.slice(root.length),new Blob([await asset.arrayBuffer()],{type:asset.type}))
  }
  assert(assets.has('/index.html'),'Build the console before running wallet acceptance.')
  const server=Bun.serve({hostname:'127.0.0.1',port:0,fetch(request){
    const path=new URL(request.url).pathname
    const file=assets.get(path==='/'?'/index.html':path)
    if(request.method!=='GET'||!file)return new Response('Static assets only',{status:404})
    return new Response(file,{headers:{'Cache-Control':'no-store','Content-Type':file.type}})
  }})
  return {url:'http://localhost:'+server.port,close:async()=>{await server.stop(true)}}
}

type State={credentialId:string,rpId:string,creates:number,assertions:number}
const authenticators=new WeakMap<Page,State>()

// Count successful platform gestures independently of the page, including
// across reloads. Retain no response data or private authenticator material.
export function authState(page:Page){
  const state=authenticators.get(page)
  assert(state)
  return {...state}
}
export async function device(browser:Browser,url:string,serviceWorkers:'allow'|'block'='block'){
  assert(/^(http:\/\/localhost|https:\/\/[a-z0-9-]+\.test):\d+$/.test(url))
  const page=await browser.newPage({serviceWorkers})
  page.setDefaultTimeout(30000)
  const state={credentialId:'',rpId:'',creates:0,assertions:0}
  authenticators.set(page,state)
  const cdp=await page.context().newCDPSession(page)
  cdp.on('WebAuthn.credentialAdded',({credential})=>{
    state.rpId=credential.rpId??''
    state.credentialId=Buffer.from(credential.credentialId,'base64').toString('base64url')
    state.creates++
  })
  cdp.on('WebAuthn.credentialAsserted',()=>state.assertions++)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
    protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,
    isUserVerified:true,automaticPresenceSimulation:true
  }})
  return page
}
