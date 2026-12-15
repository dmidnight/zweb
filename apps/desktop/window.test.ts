import {test,expect} from 'bun:test'
import {localOrigin,windowArgs,privateDirectory} from './window.ts'
import {mkdtempSync,rmSync,symlinkSync,chmodSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

test('only the local WebAuthn origin may open in the app',()=>{
  for(const value of ['http://localhost:123/a','http://localhost:123#fragment','https://localhost:123','http://localhost.example:123',
    'http://localhost:123@evil.test','http://localhost','http://127.0.0.1:4180'])
    expect(()=>localOrigin(value)).toThrow()
  const args=windowArgs('http://localhost:4180','/private/a b')
  expect(args).toContain('--user-data-dir=/private/a b')
  expect(args).toContain('--app=http://localhost:4180/')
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
