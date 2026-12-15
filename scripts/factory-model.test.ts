import { test, expect } from 'bun:test'
import { mkdtemp, rm, writeFile, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { reviewModel } from './factory-model.ts'

test('model review only passes public shell files to a local, non-redirecting model', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'factory-advice-'))
  const original = globalThis.fetch
  try {
    await writeFile(join(dir,'index.html'),'html')
    await writeFile(join(dir,'style.css'),'css')
    await writeFile(join(dir,'app.js'),'private')
    let show = {details:{format:'gguf'}, remote_host:''}
    let output = Response.json({done:true,response:'Advice'})
    let calls = 0
    globalThis.fetch = (async (url: string, options: RequestInit & {proxy?:false}) => {
      calls++
      expect(options.proxy).toBe(false)
      expect(options.redirect).toBe('error')
      expect(options.signal).toBeTruthy()
      if (url === 'http://127.0.0.1:11434/api/show') return Response.json(show)
      expect(url).toBe('http://127.0.0.1:11434/api/generate')
      expect(JSON.parse(JSON.parse(String(options.body)).prompt)).toEqual({html:'html',css:'css'})
      return output
    }) as typeof fetch
    for (const name of ['', 'external:cloud', 'https://example.org', '../bad']) {
      await expect(reviewModel(name, dir)).rejects.toThrow()
    }
    expect(calls).toBe(0)
    expect(await reviewModel('local:2b',dir)).toBe('Advice')
    output = Response.redirect('https://example.org')
    await expect(reviewModel('local',dir)).rejects.toThrow()
    output = new Response('a'.repeat(20000))
    await expect(reviewModel('local',dir)).rejects.toThrow('bound')
    show.remote_host = 'remote'
    await expect(reviewModel('local',dir)).rejects.toThrow('GGUF')
    show.remote_host = ''
    await rm(join(dir, 'style.css'))
    await symlink('app.js', join(dir, 'style.css'))
    await expect(reviewModel('local',dir)).rejects.toThrow()
  } finally {
    globalThis.fetch = original
    await rm(dir, {recursive:true,force:true})
  }
})
