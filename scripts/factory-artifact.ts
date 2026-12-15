import {execFileSync} from 'node:child_process'
import {mkdir, mkdtemp, realpath, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {basename, dirname, join, resolve} from 'node:path'

const repository = resolve(import.meta.dir, '..')
const sources = ['apps/site/index.html', 'apps/site/src/main.ts', 'apps/site/src/style.css']
const options = {timeout: 15000, maxBuffer: 2 ** 20}
function git(...args: string[]): Buffer {
  return execFileSync('git', ['--no-replace-objects', ...args], {
    cwd: repository, timeout: options.timeout, maxBuffer: options.maxBuffer,
    env: {PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_ALLOW_PROTOCOL: '', GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0'},
    stdio: ['ignore','pipe','pipe']
  })
}

type Files = [string, Buffer][]
const sha = (bytes: Buffer | string) => new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
const digest = (files: Files) => 'sha256:' + sha(JSON.stringify(files.map(([path, bytes]) => [path, sha(bytes)])))

// No build scripts or project plugins are loaded. The only code evaluated by
// the worker runtime is this literal. Source bytes are stdin data.
const compiler = `
const input = await Bun.stdin.text()
const ts = new Bun.Transpiler({loader:'ts', target:'browser', minifyWhitespace:true})
if (ts.scan(input).imports.length) throw Error('Factory input must be self-contained')
await Bun.write(Bun.stdout, ts.transformSync(input))
`

/** Produce a review artifact covering only the site shell, never publish it.
 * dir must be a fresh child of an existing private operator-owned directory.
 */
export async function buildArtifact(commit: string, dir: string): Promise<{source:string, artifact:string, bytes:number}> {
  if (!/^[0-9a-f]{40}$/.test(commit) || git('cat-file','-t',commit).toString().trim() !== 'commit') {
    throw Error('Expected a full local Git commit ID')
  }
  const rows = git('ls-tree','-r','-z','--long',commit,'--',...sources).toString().split('\0')
  const files: Files = sources.map((name, i) => {
    const row = /^100644 blob ([0-9a-f]{40}) +([0-9]+)\t(.+)$/.exec(rows[i] ?? '')
    if (!row || row[3] !== name || Number(row[2]) > options.maxBuffer) throw Error('Missing or invalid site source')
    const bytes = git('cat-file','blob',row[1])
    if (bytes.byteLength !== Number(row[2])) throw Error('Unexpected Git object size')
    return [name, bytes]
  })
  const root = await mkdtemp(join(tmpdir(), 'zweb-build-'))
  try {
    const app = execFileSync(process.execPath, ['--no-env-file','--no-install','-e',compiler], {
      cwd: root, timeout: options.timeout, maxBuffer: options.maxBuffer, input: files[1][1],
      env: {HOME: root, TMPDIR: root}, stdio: ['pipe','pipe','pipe']
    })
    if (!app.length) throw Error('Empty browser program')
    const output: Files = [['app.js',app], ['index.html',files[0][1]], ['style.css',files[2][1]]]
    // macOS exposes its system temporary directories via /tmp and /var.
    const requested = resolve(dirname(dir))
    const parent = await realpath(requested)
    const expected = process.platform === 'darwin'
      ? requested.replace(/^\/(tmp|var)(?=\/|$)/, '/private/$1') : requested
    if (parent !== expected) throw Error('Use a private output parent without symlinks')
    const destination = join(parent, basename(dir))
    await mkdir(destination, {mode: 0o700})
    for (const [name, bytes] of output) await writeFile(join(destination,name),bytes,{flag:'wx',mode:0o600})
    return {source:digest(files),artifact:digest(output),bytes:output.reduce((size,[,bytes]) => size + bytes.length, 0)}
  } finally {
    await rm(root,{recursive:true,force:true})
  }
}
