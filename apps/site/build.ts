import { copyFile, mkdir, readdir, rm } from 'node:fs/promises'
import { join } from 'node:path'

const root = import.meta.dir
export const output = join(root, 'dist')

// Only checked-in assets under public/ belong in the site deployment.
async function copyAssets(source: string, destination: string) {
  await mkdir(destination, { recursive: true })
  for (const item of await readdir(source, { withFileTypes: true })) {
    if (item.name.startsWith('.')) continue
    const from = join(source, item.name)
    const to = join(destination, item.name)
    if (item.isDirectory()) await copyAssets(from, to)
    else if (item.isFile()) await copyFile(from, to)
    else throw Error('Unexpected asset or symlink at ' + from)
  }
}

export async function buildSite() {
  const bundle = await Bun.build({
    entrypoints: [join(root, 'src/main.ts')],
    splitting: true,
    target: 'browser',
    format: 'esm',
    minify: true,
    naming: { entry: 'app.js', chunk: '[hash].js' }
  })
  if (!bundle.success) {
    throw new AggregateError(bundle.logs, 'Site build failed')
  }
  await rm(output, { force: true, recursive: true })
  await copyAssets(join(root, 'public'), output)
  await copyFile(join(root, 'src/style.css'), join(output, 'style.css'))
  for (const file of bundle.outputs) await Bun.write(join(output, file.path), file)
  await copyFile(join(Bun.resolveSync('three', root), '../../LICENSE'), join(output, 'three-LICENSE.txt'))
  let html = await Bun.file(join(root, 'index.html')).text()
  for (const file of ['app.js', 'style.css']) {
    const bytes = await Bun.file(join(output, file)).arrayBuffer()
    const version = new Bun.CryptoHasher('sha256').update(bytes).digest('hex').slice(0, 12)
    html = html.replace('./' + file, './' + file + '?v=' + version)
  }
  await Bun.write(join(output, 'index.html'), html)
  console.log('Built Zweb site at ' + output)
}

if (import.meta.main) await buildSite()
