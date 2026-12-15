// Built as a separate script. The build determines the complete list
// of immutable assets. Never cache private records, invitations, service
// replies, hosted workspace pages, credentials or arbitrary navigations.
declare const PRECACHE: Record<string,string>
declare const VERSION: string
type Lifecycle=Event & {waitUntil(work:Promise<unknown>):void}
type Fetch=Event & {request:Request,respondWith(work:Promise<Response>):void}
type Runtime={
 location:Location
 clients:{claim():Promise<void>}
 addEventListener(name:'activate'|'install',handler:(e:Lifecycle)=>void):void
 addEventListener(name:'fetch',handler:(e:Fetch)=>void):void
}
const runtime=self as unknown as Runtime
const prefix='zweb.static/1/'
const id=prefix+VERSION

runtime.addEventListener('install',event=>event.waitUntil((async()=>{
 const store=await caches.open(id)
 await Promise.all(Object.entries(PRECACHE).map(async([path,digest])=>{
  const request=new Request(new URL(path,runtime.location.href),{
   credentials:'omit',redirect:'error',cache:'no-store',mode:'same-origin',
   ...(digest?{integrity:'sha256-'+digest}:{})
  })
  const response=await fetch(request)
  if(!response.ok||response.redirected||path==='/'&&!response.headers.get('content-type')?.includes('text/html'))
   throw Error('Incomplete wallet distribution.')
  await store.put(request,response)
 }))
})()))
runtime.addEventListener('activate',event=>event.waitUntil((async()=>{
 const previous=(await caches.keys()).filter(key=>key.startsWith(prefix)&&key!==id)
 await Promise.all(previous.map(key=>caches.delete(key)))
 await runtime.clients.claim()
})()))
runtime.addEventListener('fetch',event=>{
 const request=event.request
 if(request.method!=='GET')return
 const url=new URL(request.url)
 if(url.origin!==runtime.location.origin||url.search||!Object.hasOwn(PRECACHE,url.pathname))return
 // Never replace an online navigation with an old version's HTML unless
 // the origin is offline. The next worker activates after old tabs close.
 event.respondWith((async()=>{
  if(url.pathname==='/'){
   try{
    const response=await fetch(request)
    if(response.status<500)return response
    return (await (await caches.open(id)).match('/'))??response
   }catch{/* installed client can open offline */}
  }
  const cached=await (await caches.open(id)).match(url.pathname)
  return cached??fetch(request)
 })())
})
export {}
