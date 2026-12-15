import assert from 'node:assert/strict'
import {lstatSync, readFileSync, readdirSync} from 'node:fs'
import {join, resolve} from 'node:path'

const repo = resolve(import.meta.dir, '..')
const vendor = join(repo, 'crates/discovery/vendor/if-watch')
const original = '1a66c9246b993113a22fa29461bae8336930bcde8769f9b4a7cfc4474c5693b1'
const profile = 'bae42bc598f564b64097a6c16fa2f2bf1ea44469d3d6d33f82a9f1c1731c7ab8'
const sha = (data: Uint8Array | string) => new Bun.CryptoHasher('sha256').update(data).digest('hex')

// Reconstruct the original Cargo.toml.orig from the five dependency changes.
// The original digest covers the subset copied from the published archive.
function tree(restore: boolean) {
  const paths: string[] = []
  function visit(path: string) {
    const node = lstatSync(join(vendor, path))
    if (node.isDirectory()) {
      for (const child of readdirSync(join(vendor, path))) visit(path ? path + '/' + child : child)
    } else {
      assert(node.isFile(), 'Unexpected if-watch entry')
      if (restore && ['NOTICE.md', 'LICENSE-MIT'].includes(path)) return
      paths.push(path)
    }
  }
  visit('')
  return sha(JSON.stringify(paths.sort().map(path => {
    const bytes = readFileSync(join(vendor, path))
    const input = restore && path === 'Cargo.toml' ? bytes.toString()
      .replace('netlink-sys = { version = "0.9.0"', 'netlink-sys = { version = "0.8.8"')
      .replace('netlink-packet-core = { version = "0.9.0"', 'netlink-packet-core = { version = "0.8.1"')
      .replace('netlink-packet-route = { version = "0.33.0"', 'netlink-packet-route = { version = "0.28.0"')
      .replace('netlink-proto = { version = "0.13.0"', 'netlink-proto = { version = "0.12.0"')
      .replace('rtnetlink = { version = "0.23.0"', 'rtnetlink = { version = "0.20.0"') : bytes
    return [path, sha(input)]
  })))
}

export function verifyIfWatch() {
  assert.equal(tree(true), original, 'Patched if-watch differs from upstream sources')
  assert.equal(tree(false), profile, 'if-watch dependency profile or notices changed')
  for (const dir of ['crates/discovery', 'backend']) {
    const manifest = Bun.TOML.parse(readFileSync(join(repo, dir, 'Cargo.toml'), 'utf8')) as {
      patch: {'crates-io': {'if-watch': {path: string}}}
    }
    assert.equal(resolve(repo, dir, manifest.patch['crates-io']['if-watch'].path), vendor)
    const lock = Bun.TOML.parse(readFileSync(join(repo, dir, 'Cargo.lock'), 'utf8')) as {
      package: {name: string, version: string, source?: string}[]
    }
    const rows = lock.package.filter(p => p.name === 'if-watch')
    assert(rows.length === 1 && rows[0].version === '3.2.2' && !rows[0].source,
      dir + ' must use the pinned if-watch profile')
    assert(!lock.package.some(p => p.name === 'paste'), dir + ' still depends on paste')
  }
  const purl = 'pkg:cargo/if-watch@3.2.2?zweb_profile=netlink09'
  return {
    type: 'library' as const, 'bom-ref': purl, name: 'if-watch', version: '3.2.2', purl,
    hashes: [{alg: 'SHA-256', content: profile}],
    externalReferences: [{type: 'vcs' as const, url: 'https://github.com/libp2p/if-watch/tree/f6271229b3505bb1e245aad3d078bf571bb4e20e'}]
  }
}

if (import.meta.main) console.log(verifyIfWatch())
