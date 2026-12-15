import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {verifyExport} from '../verifier/index.ts'

const cli = fileURLToPath(new URL('./index.ts', import.meta.url))
function run(...args:string[]){
  const child = Bun.spawnSync([process.execPath,cli,...args])
  return {status:child.exitCode,stdout:child.stdout.toString(),stderr:child.stderr.toString()}
}

test('simulator signs an isolated exercise, emits trust pins and protects existing files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'web5-simulation-'))
  using cleanup = {[Symbol.dispose]:()=>rmSync(dir, {recursive:true, force:true})}
  const path = join(dir, 'realm.json')
  const result = run('--out', path)
  assert.equal(result.status, 0, result.stderr)
  const match = result.stdout.match(/^Signer +([\w:]+)\nHead +([\w:]+)/m)
  assert(match)
  const [, fingerprint, head] = match
  const data = readFileSync(path, 'utf8')
  const book:import('../../packages/kernel/index.ts').Book = JSON.parse(data)
  assert.equal(verifyExport(book, {fingerprint, head}).integrity, 'verified')
  assert.equal(book.publicKey.d, undefined)
  assert.equal(book.state.now, '2026-12-14T13:00:00.000Z')
  assert.equal(book.state.resources.orders[0].status, 'settled')
  assert.equal(book.events.some(e => e.body.command.evidence === 'Self approval'), false)
  assert.notEqual(run('--out', path).status, 0)
  assert.equal(readFileSync(path, 'utf8'), data)
}, 15000)

test('simulator rejects missing output paths', () => {
  const result = run('--out')
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /Usage/)
}, 15000)
