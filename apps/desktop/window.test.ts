import {test,expect} from 'bun:test'
import {checkWallet,hostedOrigin,localOrigin,profileName,windowArgs,privateDirectory} from './window.ts'
import {mkdtempSync,rmSync,symlinkSync,chmodSync} from 'node:fs'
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

test('hosted wallets require the exact configured canonical HTTPS origin',()=>{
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
  expect(windowArgs(target,'/home/desktop',target)).toContain('--app='+target+'/')
  const origins=[target,'https://wallet.test','https://other.test:4180','https://localhost:4180','http://localhost:4180']
  expect(new Set(origins.map(profileName)).size).toEqual(origins.length)
  expect(profileName(target)).toMatch(/^profile-https-[0-9a-f]{64}$/)
})

test('hosted checks require service identity, readiness and HTML at the same origin without redirects',async()=>{
  const origin='https://wallet.test'
  const paths=['/api/health','/api/ready','/']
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
