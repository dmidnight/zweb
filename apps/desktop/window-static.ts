// Desktop wallet distribution. Its dedicated loopback origin serves the
// packaged client only. A separately operated node can disappear at any time.
import {lstatSync,readFileSync,readdirSync} from 'node:fs'
import {join} from 'node:path'
import {localOrigin} from './window.ts'

const headers={
  'Cache-Control':'no-store',
  'X-Content-Type-Options':'nosniff',
  'Cross-Origin-Resource-Policy':'same-origin',
  'Referrer-Policy':'no-referrer',
  'Permissions-Policy':'publickey-credentials-create=(self), publickey-credentials-get=(self), camera=(self)',
  'Content-Security-Policy':"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' https: http://localhost:*; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
}
const mimes=new Map([
  ['js','text/javascript; charset=utf-8'],['css','text/css; charset=utf-8'],
  ['svg','image/svg+xml'],['woff2','font/woff2'],['png','image/png'],
  ['wasm','application/wasm'],['webmanifest','application/manifest+json']
])
function portNumber(value:string) {
  if(!/^[1-9][0-9]{0,4}$/.test(value)||Number(value)>65535||Number(value)===80)
    throw Error('Use a stable non-default loopback port.')
  return Number(value)
}

export function desktopPorts(env:Record<string,string|undefined>){
  const port=portNumber(env.ZWEB_DESKTOP_PORT??'4280')
  const node=localOrigin('http://localhost:'+portNumber(env.PORT??'4180'))
  if(port===Number(new URL(node).port))throw Error('Wallet and workspace require separate origins.')
  return {port,node}
}

export function staticClient(root:string,node:string) {
  const workspace=localOrigin(node)
  const base=join(root,'apps/console/dist')
  const assetRoot=join(base,'assets')
  if(!lstatSync(base).isDirectory()||!lstatSync(assetRoot).isDirectory()||!lstatSync(join(base,'index.html')).isFile())
    throw Error('Invalid desktop static assets.')
  const template=readFileSync(join(base,'index.html'),'utf8')
  if(!template.includes('<head>'))throw Error('Invalid desktop wallet document.')
  // A suggestion for an explicitly selected relay or DWN. The client
  // authenticates every provider separately before it can store anything.
  const html=template.replace('<head>','<head><meta name="zweb-node" content="'+workspace+'">')
  const assets=new Map<string,{body:Uint8Array<ArrayBuffer>,type:string}>()
  const paths=['mark.svg','wallet-worker.js','manifest.webmanifest',
     ...readdirSync(assetRoot).filter(leaf=>/^[a-zA-Z0-9._-]+$/.test(leaf)).map(leaf=>'assets/'+leaf)]
  for(const path of paths){
    const type=mimes.get(path.split('.').at(-1)!)
    const file=join(base,path)
    if(type&&lstatSync(file,{throwIfNoEntry:false})?.isFile()){
      assets.set('/'+path,{type,body:readFileSync(file)})
    }
  }
  return (request:Request,port:number)=>{
    const {pathname}=new URL(request.url)
    const host='localhost:'+port
    if(request.headers.get('host')!==host||
      (request.headers.has('origin')&&request.headers.get('origin')!=='http://'+host))
      return new Response(null,{status:403,headers})
    if(request.method!=='GET'&&request.method!=='HEAD')return new Response(null,{status:405,headers})
    if(pathname==='/workspace/'||pathname==='/workspace')
      return new Response(null,{status:303,headers:{...headers,Location:workspace+'/workspace/'}})
    const entry=pathname==='/'||pathname==='/index.html'
        ?{body:html,type:'text/html; charset=utf-8'}:assets.get(pathname)
    if(!entry)return new Response(null,{status:404,headers})
    return new Response(request.method==='HEAD'?null:entry.body,{headers:{...headers,'Content-Type':entry.type}})
  }
}

export function serveClient(root:string,node:string,port:number){
  const handler=staticClient(root,node)
  const serve=(hostname:string,port:number)=>Bun.serve({
    hostname,port,reusePort:false,ipv6Only:hostname==='::1',development:false,maxRequestBodySize:1024,
    fetch:(request,server)=>handler(request,server.port!)
  })
  // Both address families must be ours before we open the stable browser
  // origin. Never reuse a listener or fall back to an empty browser profile.
  const ipv4=serve('127.0.0.1',port)
  try{
    const ipv6=serve('::1',ipv4.port!)
    return {
      origin:localOrigin('http://localhost:'+ipv4.port),
      async close(){await Promise.all([ipv6.stop(true),ipv4.stop(true)])}
    }
  }catch(e){
    void ipv4.stop(true)
    throw e
  }
}
