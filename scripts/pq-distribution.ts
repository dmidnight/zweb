// Run after scripts/attest.ts build. Disposable local roots sign update
// intents only. Nothing signs, replaces or adds to release evidence.
import assert from 'node:assert/strict'
import {mkdtempSync, readFileSync, rmSync, statSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {mandatory, root, source, type Qualification} from './qualification.ts'

const artifact = 'crates/authority/target/release/zweb-update'
const update = join(root, artifact)
const authority = join(root, 'crates/authority/target/release/zweb-authority')
const manifest = join(root, '.local/release/manifest.json')
const inventory = join(root, '.local/release/sbom.cdx.json')
const report = join(root, '.local/qualification/report.json')
const qualification = JSON.parse(readFileSync(report, 'utf8')) as Qualification
assert(qualification.release && qualification.passed && !qualification.source.dirty)
assert.deepEqual(qualification.source, source(), 'Requalify the clean checkout before staging an update')
assert.deepEqual(qualification.checks.map(check => check.name), mandatory)
const hash = (bytes: Buffer) => new Bun.CryptoHasher('sha384').update(bytes).digest('hex')
const dir = mkdtempSync(join(tmpdir(), 'zweb-update-'))
const state = join(dir, 'state')
type Receipt = {root: string, counter: number, artifact: string, head: string}

function run(binary: string, args: string[], rejection?: string) {
  const p = Bun.spawnSync([binary, ...args], {cwd: dir, stdin: 'ignore', timeout: 30000})
  assert.equal(p.exitCode, rejection ? 1 : 0, args[0] + ' — ' + p.stderr.toString().trim())
  if (rejection) assert.equal(p.stderr.toString().trim(), rejection)
  return p.stdout
}
function save(name: string, bytes: Buffer | string) {
  const path = join(dir, name)
  writeFileSync(path, bytes, {mode: 0o600, flag: 'wx'})
  return path
}
function provision(epoch: number, minimum: number) {
  const keys = [0, 1].map(n => join(dir, epoch + '-' + n + '.key'))
  const signers = {threshold: 2, keys: keys.map(key => JSON.parse(run(authority, ['keygen', key]).toString()) as string)}
  const policy = Buffer.from(JSON.stringify({
    profile: 'zweb.update-root/1', network: 'signed-local', epoch, minimum, checks: mandatory,
    platform: process.platform, arch: process.arch, artifact, signers
  }))
  const pin = hash(policy)
  const path = save('root-' + epoch + '.json', policy)
  const sign = (intent: string) => keys.map((key, n) =>
    save(epoch + '-' + n + '-' + hash(readFileSync(intent)) + '.proof', run(authority, ['sign', key, intent])))
  return {args: [path, pin], pin, sign}
}
try {
  assert.equal(statSync(dir).mode & 0o077, 0)
  const current = provision(1, 1)
  const next = provision(2, 8)
  const boot = JSON.parse(run(update, ['bootstrap', ...current.args, state]).toString()) as Receipt
  assert.equal(boot.head, current.pin)
  const inputs = [manifest, inventory, report, update]
  const intent = save('release', run(update, ['prepare', ...current.args, '7', ...inputs]))
  const proofs = current.sign(intent)
  const args = ['verify', ...current.args, state, boot.head, ...inputs, intent]
  run(update, [...args, proofs[0]], 'unsatisfied threshold')
  const receipt = JSON.parse(run(update, [...args, ...proofs]).toString()) as Receipt
  assert.equal(receipt.counter, 7)
  assert.equal(receipt.root, current.pin)
  assert.equal(receipt.artifact, hash(readFileSync(update)))
  const staged = join(state, receipt.artifact)
  assert.equal(statSync(staged).mode & 0o111, 0)
  assert.equal(hash(readFileSync(staged)), receipt.artifact)
  run(update, ['verify', ...current.args, state, receipt.head, ...inputs, intent, ...proofs],
    'stale, conflicting or restored checkpoint')

  const rotation = save('rotation', run(update, ['prepare-rotation', ...current.args, ...next.args]))
  const oldProofs = current.sign(rotation)
  const newProofs = next.sign(rotation)
  const rotate = ['rotate', ...current.args, state, receipt.head, ...next.args, rotation]
  run(update, [...rotate, ...oldProofs], 'unsatisfied threshold')
  const rolled = JSON.parse(run(update, [...rotate, ...oldProofs, ...newProofs]).toString()) as Receipt
  assert.equal(rolled.root, next.pin)
  assert.equal(rolled.counter, receipt.counter)
  const successor = save('successor', run(update, ['prepare', ...next.args, '8', ...inputs]))
  const accepted = JSON.parse(run(update, ['verify', ...next.args, state, rolled.head,
    ...inputs, successor, ...next.sign(successor)]).toString()) as Receipt
  assert.equal(accepted.counter, 8)
  assert.equal(accepted.root, next.pin)
  assert.equal(accepted.artifact, receipt.artifact)
  assert.notEqual(accepted.head, rolled.head)
  console.log('Verified local staging, replay rejection and dual root rotation across ' +
    mandatory.length + ' checks. Ephemeral signatures confer no release approval.')
} finally {
  rmSync(dir, {recursive: true, force: true})
}
