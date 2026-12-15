import assert from 'node:assert/strict'
import {lstatSync, readFileSync, readdirSync} from 'node:fs'
import {join} from 'node:path'

const root = import.meta.dir
const unmodified = '89d63783803eb10de5e98b4a249d4456501c90a4c47ccf26523cda43d0a836f5'
const profile = '8a01fa009fc818165e083b3ddeecbab9058edf7bd3b8024b61cf2b86ca999cc6'
const sha = (data: Uint8Array | string) => new Bun.CryptoHasher('sha256').update(data).digest('hex')

// Digest every file, including the licenses and README used by include_str!.
function tree(dir: string, restore: boolean) {
  const paths: string[] = []
  function visit(path: string) {
    const node = lstatSync(join(dir, path))
    if (node.isDirectory()) {
      for (const child of readdirSync(join(dir, path))) visit(join(path, child))
    } else {
      assert(node.isFile(), 'Unexpected entry in Postcard sources')
      paths.push(path)
    }
  }
  visit('')
  return sha(JSON.stringify(paths.sort().map(path => {
    const bytes = readFileSync(join(dir, path))
    const input = restore && path === 'Cargo.toml'
      ? bytes.toString().replace('\ndefault = []\n', '\ndefault = ["heapless-cas"]\n')
      : bytes
    return [path, sha(input)]
  })))
}

export function verifyPostcard() {
  const dir = join(root, 'vendor/postcard')
  assert.equal(tree(dir, true), unmodified, 'Postcard differs from the upstream sources')
  assert.equal(tree(dir, false), profile, 'Postcard feature profile changed')
  const lock = Bun.TOML.parse(readFileSync(join(root, 'Cargo.lock'), 'utf8')) as {
    package: {name: string, version: string, source?: string}[]
  }
  const rows = lock.package.filter(p => p.name === 'postcard')
  assert(rows.length === 1 && rows[0].version === '1.2.0' && !rows[0].source,
    'Treasury must use the vendored Postcard profile')
  assert(!lock.package.some(p => p.name === 'heapless' || p.name === 'atomic-polyfill'),
    'Unexpected embedded dependency in the treasury signer')
  const purl = 'pkg:cargo/postcard@1.2.0?zweb_profile=alloc'
  return {
    type: 'library' as const, 'bom-ref': purl, name: 'postcard', version: '1.2.0', purl,
    hashes: [{alg: 'SHA-256', content: profile}],
    externalReferences: [{type: 'vcs' as const, url: 'https://github.com/jamesmunns/postcard/tree/f02e1047fb7fcab023000aa63ffca06fea44836e/source/postcard'}]
  }
}

if (import.meta.main) console.log(verifyPostcard())
