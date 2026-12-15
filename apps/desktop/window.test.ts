import {test,expect} from 'bun:test'
import {checkWallet,hostedOrigin,localOrigin,profileName,windowArgs,privateDirectory} from './window.ts'
import {mkdirSync,mkdtempSync,rmSync,symlinkSync,chmodSync,writeFileSync} from 'node:fs'
import {desktopPorts,staticClient} from './window-static.ts'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

test('only the local WebAuthn origin may open by default',()=>{
  for(const value of ['http://localhost:123/a','http://localhost:123#fragment','https://localhost:123','http://localhost.example:123',
    'http://localhost:123@evil.test','http://localhost','http://127.0.0.1:4180'])
    expect(()=>localOrigin(value)).toThrow()
  const args=windowArgs('http://localhost:4180','/private/a b')
  expect(args).toContain('--user-data-dir=/private/a b')
  expect(args).toContain('--app=http://localhost:4180/')
  expect(profileName('http://localhost:4180')).toBe('profile-4180')
  expect(()=>windowArgs('https://wallet.test','/private/wallet')).toThrow()
})

test('hosted workspaces require the exact configured canonical HTTPS origin',()=>{
  const target='https://wallet.test:4180'
  for(const value of ['','not-an-origin','file:///tmp/zweb','http://localhost:4180','https://wallet.test:443',
    'https://user:secret@wallet.test','https://wallet.test@other.test','https://wallet.test/',
    'https://wallet.test?#','https://wallet.test?token=secret','https://wallet.test#access',
    'https://wallet.test/path','https://wallet.test/../','https://wallet.test\\foo','https://wallet.test.',
    'https://wallet..test','https://Wallet.test','https://%77allet.test','https://wallet.test:0',
    'https://127.0.0.1','https://[::1]','https://wallet.test\n']){
    expect(()=>hostedOrigin(value)).toThrow('ZWEB_DESKTOP_ORIGIN')
  }
  expect(()=>windowArgs('https://other.test','/home/desktop',target)).toThrow()
  expect(()=>windowArgs('http://localhost:4180','/home/desktop',target)).toThrow()
  expect(windowArgs(target,'/home/desktop',target)).toContain('--app='+target+'/workspace/')
  expect(windowArgs(target,'/home/desktop',target,false)).toContain('--app='+target+'/workspace/')
  const origins=[target,'https://wallet.test','https://other.test:4180','https://localhost:4180','http://localhost:4180']
  expect(new Set(origins.map(profileName)).size).toEqual(origins.length)
  expect(profileName(target)).toMatch(/^profile-https-[0-9a-f]{64}$/)
})

test('the local launch probe only requests the selected entry document',async()=>{
  const requests:string[]=[]
  const probe=async(url:string)=>{
    requests.push(url)
    return new Response('<title>Zweb</title>',{headers:{'Content-Type':'text/html'}})
  }
  await checkWallet('http://localhost:4280',probe)
  expect(requests).toEqual(['http://localhost:4280/'])
  await checkWallet('http://localhost:4180',probe,true)
  expect(requests).toEqual(['http://localhost:4280/','http://localhost:4180/workspace/'])
})

test('hosted checks require service identity, readiness and HTML at the same origin without redirects',async()=>{
  const origin='https://wallet.test'
  const paths=['/api/health','/api/ready','/workspace/']
  const calls:string[]=[]
  async function probe(url:string,options:BunFetchRequestInit){
    expect(options.redirect).toBe('error')
    expect(options.credentials).toBe('omit')
    expect(options.tls?.rejectUnauthorized).toBe(true)
    expect(new URL(url).origin).toBe(origin)
    const path=new URL(url).pathname
    calls.push(path)
    if(path==='/api/health')return Response.json({profile:'zweb.wallet/1'})
    if(path==='/api/ready')return Response.json({ready:true})
    return new Response('<p>Wallet</p>',{headers:{'Content-Type':'text/html; charset=utf-8'}})
  }
  await checkWallet(origin,probe)
  expect(calls).toEqual(paths)
  for(const path of paths){
    for(const bad of [Response.redirect('https://other.test/'),Response.json({profile:'other',ready:false})]){
      calls.length=0
      await expect(checkWallet(origin,async(url,options)=>{
        const good=await probe(url,options)
        return url===origin+path?bad:good
      })).rejects.toThrow()
      expect(calls).toEqual(paths.slice(0,paths.indexOf(path)+1))
    }
  }
})

test('profile isolation rejects symlinks and public directories',()=>{
  const dir=mkdtempSync(join(tmpdir(),'desktop-'))
  try {
    const profile=privateDirectory(join(dir,'private'))
    symlinkSync(profile,join(dir,'link'))
    expect(()=>privateDirectory(join(dir,'link'))).toThrow()
    chmodSync(profile,0o755)
    expect(()=>privateDirectory(profile)).toThrow()
  } finally {rmSync(dir,{recursive:true})}
})

test('wallet and workspace ports are independent and always explicit',()=>{
  expect(desktopPorts({})).toEqual({node:'http://localhost:4180',port:4280})
  expect(desktopPorts({PORT:'5300'})).toEqual({node:'http://localhost:5300',port:4280})
  for(const bad of ['-1','80','0','0043','65536','4200.1','localhost:4280','4280/?','\n']){
    expect(()=>desktopPorts({ZWEB_DESKTOP_PORT:bad})).toThrow()
    expect(()=>desktopPorts({PORT:bad})).toThrow()
  }
  expect(()=>desktopPorts({PORT:'4280'})).toThrow()
})

test('static wallet serves immutable bundled assets with no node or credential API',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'offline-wallet-'))
  const base=join(dir,'apps/console/dist')
  const origin='http://localhost:4280'
  try {
    mkdirSync(join(base,'assets'),{recursive:true})
    writeFileSync(join(base,'index.html'),'<html><head></head><body>Wallet</body></html>')
    writeFileSync(join(base,'assets/main.js'),'console.log("local")')
    writeFileSync(join(base,'assets/private.key'),'secret')
    symlinkSync(join(base,'assets/private.key'),join(base,'assets/wrong.js'))
    writeFileSync(join(base,'wallet-worker.js'),'/* worker */')
    const handler=staticClient(dir,'http://localhost:4180')
    const request=(path:string,method='GET',headers:Record<string,string>={})=>handler(new Request(origin+path,{
      method,headers:{host:'localhost:4280',...headers}
    }),4280)
    const wallet=request('/')
    expect(wallet.status).toBe(200)
    expect(await wallet.text()).toContain('<meta name="zweb-node" content="http://localhost:4180">')
    expect(wallet.headers.get('content-security-policy')).toContain("frame-ancestors 'none'")
    expect(wallet.headers.get('permissions-policy')).toContain('camera=(self)')
    expect(request('/','GET',{Host:'other.test:4280'}).status).toBe(403)
    expect(request('/','GET',{Origin:'http://localhost:4180'}).status).toBe(403)
    expect(request('/','POST').status).toBe(405)
    expect(request('/wallet-worker.js').headers.get('content-type')).toContain('javascript')
    expect(await request('/assets/main.js','HEAD').text()).toBe('')
    writeFileSync(join(base,'assets/main.js'),'changed')
    expect(await request('/assets/main.js').text()).toBe('console.log("local")')
    for (const path of ['/api/health','/api/session','/api/auth/register','/api/edge/info','/assets/private.key','/assets/wrong.js','/assets/%2F','/.env','/service/realm.sqlite','//other.test']){
      expect(request(path).status).toBe(404)
    }
    const workspace=request('/workspace/?redirect=https://other.test')
    expect(workspace.status).toBe(303)
    expect(workspace.headers.get('location')).toBe('http://localhost:4180/workspace/')
  } finally {rmSync(dir,{recursive:true})}
})
