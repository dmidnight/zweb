import { expect, test } from 'bun:test'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readdir, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildArtifact } from './factory-artifact.ts'

test('rebuild the pinned site shell in fresh directories and reject mutable revisions and existing outputs', async () => {
  const commit = execFileSync('git',['rev-parse','HEAD'],{cwd:import.meta.dir,encoding:'utf8'}).trim()
  const root = await mkdtemp(join(tmpdir(),'zweb-factory-check-'))
  try {
    const a = join(root,'one'), b = join(root,'two')
    const first = await buildArtifact(commit,a)
    expect(first).toEqual(await buildArtifact(commit,b))
    expect(first.source).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(first.artifact).toMatch(/^sha256:[0-9a-f]{64}$/)
    const names = ['app.js','index.html','style.css']
    expect((await readdir(a)).sort()).toEqual(names)
    expect(first.bytes).toBe(names.reduce((n,name) => n+Bun.file(join(a,name)).size,0))
    for (const wrong of ['HEAD','--help',commit+':apps/site','f'.repeat(40)]) {
      await expect(buildArtifact(wrong,join(root,'unexpected'))).rejects.toThrow()
    }
    await expect(buildArtifact(commit,a)).rejects.toThrow()
    const redirect = join(root,'redirect')
    await symlink(a,redirect)
    await expect(buildArtifact(commit,redirect)).rejects.toThrow()
    await expect(buildArtifact(commit,join(redirect,'nested'))).rejects.toThrow()
    expect((await readdir(root)).sort()).toEqual(['one','redirect','two'])
  } finally {
    await rm(root,{recursive:true,force:true})
  }
})
