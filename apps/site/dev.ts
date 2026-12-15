import { join } from 'node:path'
import { buildSite, output } from './build.ts'

await buildSite()
const assets = new Map<string, string>([['/', join(output, 'index.html')]])
for await (const file of new Bun.Glob('**/*').scan({ cwd: output, onlyFiles: true })) {
  assets.set('/' + file, join(output, file))
}

const server = Bun.serve({
  hostname: '127.0.0.1',
  port: Number(Bun.env.SITE_PORT ?? '4181'),
  fetch(request) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } })
    }
    const path = assets.get(new URL(request.url).pathname)
    if (!path) return new Response('Not found', { status: 404 })
    const file = Bun.file(path)
    const headers = new Headers({
      'Content-Type': file.type,
      'Content-Length': String(file.size),
      'Cache-Control': 'no-store',
      'Accept-Ranges': 'bytes',
      'X-Content-Type-Options': 'nosniff'
    })
    if (request.method === 'HEAD') return new Response(null, { headers })
    const range = /^bytes=(\d+)-(\d*)$/.exec(request.headers.get('range') ?? '')
    if (!range) return new Response(file, { headers })
    const start = Number(range[1])
    const end = Math.min(file.size - 1, Number(range[2] || file.size - 1))
    if (start > end) return new Response(null, {
      status: 416, headers: { 'Content-Range': 'bytes */' + file.size }
    })
    headers.set('Content-Length', String(end - start + 1))
    headers.set('Content-Range', 'bytes ' + start + '-' + end + '/' + file.size)
    return new Response(file.slice(start, end + 1), { headers, status: 206 })
  }
})
console.log('Preview Zweb at http://localhost:' + server.port + '/')
