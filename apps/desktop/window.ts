import {accessSync, constants, lstatSync, mkdirSync} from 'node:fs'
import {join} from 'node:path'
import {createHash} from 'node:crypto'
import {isIP} from 'node:net'

export function privateDirectory(path: string) {
  mkdirSync(path,{recursive:true,mode:0o700})
  const info=lstatSync(path)
  if (!info.isDirectory() || info.uid!==process.getuid?.() || (info.mode & 0o077)!==0)
    throw Error('The Zweb desktop directory must be private and owned by this account.')
  return path
}

export function localOrigin(value: string) {
  const origin = new URL(value)
  if (origin.protocol!=='http:' || origin.hostname!=='localhost' || origin.origin!==value || !origin.port)
    throw Error('Desktop requires an exact localhost wallet origin with a port.')
  return origin.origin
}

export function hostedOrigin(value:string) {
  // Use the same canonical origin as browser WebAuthn and the service.
  // Never reflect a malformed value (which could contain credentials).
  const invalid=()=>Error('ZWEB_DESKTOP_ORIGIN requires an exact HTTPS origin with a DNS name and no trailing slash.')
  if(!URL.canParse(value))throw invalid()
  const url=new URL(value)
  if(url.protocol!=='https:' || url.origin!==value || url.port==='0' || isIP(url.hostname) ||
    url.hostname.length>253 || url.hostname.split('.').some(label=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))
    throw invalid()
  return url.origin
}

export function profileName(origin:string) {
  if(origin.startsWith('https:'))
    return 'profile-https-'+createHash('sha256').update(hostedOrigin(origin)).digest('hex')
  return 'profile-'+new URL(localOrigin(origin)).port
}

type Probe=(url:string,options:BunFetchRequestInit)=>Promise<Response>
export async function checkWallet(origin:string, probe:Probe=fetch,workspace=false) {
  const hosted=origin.startsWith('https:')
  const base=hosted?hostedOrigin(origin):localOrigin(origin)
  const read=async(path:string,mime:string)=>{
    const response=await probe(base+path,{credentials:'omit',redirect:'error',
      signal:AbortSignal.timeout(5000),tls:{rejectUnauthorized:true}})
    if(!response.ok || response.redirected || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!==mime){
      await response.body?.cancel()
      throw Error('Unexpected response while opening the desktop application.')
    }
    return response
  }
  if(hosted){
    const health=await (await read('/api/health','application/json')).json()
    if(health?.profile!=='zweb.wallet/1')throw Error('The configured service did not identify a Zweb workspace.')
    const ready=await (await read('/api/ready','application/json')).json()
    if(ready?.ready!==true)throw Error('The configured workspace is unavailable.')
  }
  await (await read(hosted||workspace?'/workspace/':'/','text/html')).body?.cancel()
}

export function browserPath() {
  if (process.platform!=='darwin') throw Error('The desktop app currently supports macOS.')
  for(const name of ['Google Chrome','Brave Browser','Microsoft Edge','Chromium']) {
    const binary=join('/Applications',name+'.app','Contents','MacOS',name)
    try { accessSync(binary, constants.X_OK); return binary } catch { /* try the next supported host */ }
  }
  throw Error('Install Chrome, Brave, Edge or Chromium in /Applications for the desktop window.')
}

export function windowArgs(origin: string, profile: string, configured?:string,workspace=false) {
  const expected=configured===undefined?localOrigin(origin):hostedOrigin(configured)
  if(origin!==expected)throw Error('Wallet origin changed before desktop launch.')
  return ['--app='+expected+(configured!==undefined||workspace?'/workspace/':'/'), '--user-data-dir='+profile,
    '--no-first-run','--no-default-browser-check','--disable-background-mode','--window-size=1240,860']
}
