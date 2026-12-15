// Shared by the CLI, browser tests and the compiled desktop host. Packaged
// callers provide a binary and static assets and never invoke the toolchain.
import { existsSync, mkdirSync, lstatSync } from 'node:fs'
import { createServer, createConnection } from 'node:net'
import { dirname, join, relative, resolve } from 'node:path'

type Env = Record<string, string | undefined>
export interface LocalOptions {
  root?: string
  port?: number
  dataDir?: string
  binary?: string
  reuse?: boolean
  build?: boolean
  env?: Env
}
export interface LocalService {
  url: string
  owned: boolean
  close: () => Promise<void>
  exited: Promise<void>
}

function buildLocal(root: string) {
  const run = (...cmd: string[]) => {
    const result = Bun.spawnSync(cmd, { cwd:root, stdout:'inherit', stderr:'inherit', stdin:'ignore' })
    if (!result.success) throw Error(cmd.slice(0, 3).join(' ') + ' failed')
  }
  if (!existsSync(join(root, 'node_modules', 'react', 'package.json'))) {
    run(process.execPath, 'install', '--frozen-lockfile')
  }
  run(process.execPath, 'run', 'build')
  run('cargo', '+1.96.0', 'build', '--locked', '--manifest-path', 'backend/Cargo.toml', '--bin', 'web5')
}

// Reserve only long enough to select a loopback port. The real listener
// still has to bind it and pass readiness before any page can open.
function ephemeralPort(): Promise<number> {
  return new Promise((ok, fail) => {
    const server = createServer()
    server.once('error', fail)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      server.close(() => {
        if (!address || typeof address === 'string') fail(Error('No local port available'))
        else ok(address.port)
      })
    })
  })
}

function socketOpen(path: string): Promise<boolean> {
  return new Promise(resolve => {
    const socket = createConnection(path)
    const finish = (ok:boolean) => { socket.destroy(); resolve(ok) }
    socket.once('connect', () => finish(true))
    socket.once('error', () => finish(false))
    socket.setTimeout(500, () => finish(false))
  })
}

async function probe(url:string, path:string, field:'ready'|'profile', value:string|boolean) {
  const response = await fetch(url + path, { redirect:'manual', signal:AbortSignal.timeout(1500) }).catch(() => null)
  if (!response) return null
  const data:unknown = await response.json().catch(() => null)
  return !!(response.ok && data && typeof data === 'object' && Reflect.get(data, field) === value)
}

export async function launchLocal(options: LocalOptions = {}): Promise<LocalService> {
  const root = resolve(options.root ?? join(import.meta.dir, '..'))
  const env: Env = Object.fromEntries(Object.entries(options.env ?? process.env)
    .filter(([key]) => /^(ZWEB_|WEB5_|OLLAMA_|DATABASE_URL$|DATA_DIR$|PORT$|PATH$|HOME$|TMPDIR$|SSL_CERT_)/.test(key)))
  // Managed installations must never auto-enroll developer keys or attach
  // to an unrelated local server when a required transport is missing.
  const managed = env.WEB5_PRODUCTION==='1' || env.WEB5_REQUIRE_CUSTODY==='1'
  if (managed && (!env.WEB5_WITNESS_SOCKET ||
      !(env.WEB5_CUSTODY_SOCKET || (env.WEB5_CUSTODY_URL && env.WEB5_CUSTODY_PIN_FILE)))) {
    throw Error('Managed mode requires explicit custody and witness transports.')
  }
  const requested = options.port ?? Number(env.PORT || 4180)
  if (!Number.isInteger(requested) || requested<0 || requested>65535) throw Error('Invalid PORT')
  const port = requested || await ephemeralPort()
  const local = 'http://127.0.0.1:' + port
  const url = env.WEB5_ORIGIN || 'http://localhost:' + port
  const parsed = new URL(url)
  if (parsed.origin !== url || !(parsed.protocol==='https:' || (parsed.protocol==='http:' && parsed.hostname==='localhost'))) {
    throw Error('WEB5_ORIGIN must be HTTPS or localhost and have no trailing slash')
  }
  if (requested) {
    const existing = await probe(local, '/api/health', 'profile', 'zweb.wallet/1')
    if (existing !== null) {
      if (managed || !existing || options.reuse===false) throw Error('Port ' + port + ' is already in use.')
      if (!await probe(local, '/api/ready', 'ready', true)) throw Error('The existing Zweb service is unavailable.')
      return { url, owned:false, close:async()=>{}, exited:Promise.resolve() }
    }
  }
  if (options.build ?? !options.binary) buildLocal(root)
  const binary = resolve(options.binary ?? join(root, 'backend/target/debug/web5'))
  if (!existsSync(binary)) throw Error('Missing Zweb binary at ' + binary)
  const base = resolve(options.dataDir || env.DATA_DIR || join(root, '.local/wallet-pq'))
  // Keep socket paths shorter than the macOS sun_path limit, including when
  // temporary directories and Application Support have long path prefixes.
  const cwd = dirname(base)
  mkdirSync(cwd, { recursive:true, mode:0o700 })
  for (const key of Object.keys(env)) {
    if (key.startsWith('WEB5_') && /_(FILE|SOCKET|DIR)$/.test(key) && env[key]) env[key] = resolve(env[key]!)
  }
  Object.assign(env, {
    DATA_DIR:base, HOST:'127.0.0.1', PORT:String(port), WEB5_ORIGIN:url,
    WEB5_STATIC_DIR:env.WEB5_STATIC_DIR || join(root, 'apps/console/dist')
  })

  const children: Bun.Subprocess[] = []
  let stopped: Promise<void> | undefined
  let failure: Error | undefined
  const close = () => stopped ??= (async () => {
    for (const child of [...children].reverse()) {
      if (child.exitCode !== null || child.signalCode) continue
      child.kill('SIGTERM')
      const timeout = setTimeout(() => child.kill('SIGKILL'), 5000)
      try { await child.exited } finally { clearTimeout(timeout) }
    }
  })()
  const spawn = (role:string, childEnv:Env) => {
    if (stopped) throw failure ?? Error('Service stopped')
    const child = Bun.spawn([binary,role], {cwd,env:childEnv,stdin:'ignore',stdout:'inherit',stderr:'inherit'})
    children.push(child)
    void child.exited.then(code => {
      if (!stopped) {
        failure = Error('Zweb ' + role + ' stopped unexpectedly (' + code + ')')
        void close()
      }
    })
  }
  async function waitFor(role:string, probe:()=>Promise<boolean|null>) {
    const deadline = Date.now() + 30000
    while (!stopped && Date.now() < deadline) {
      if (await probe()) return
      await Bun.sleep(75)
    }
    throw failure ?? Error(role + ' did not become ready.')
  }
  async function startPrivate(role:'custody'|'witness',suffix:string) {
    const prefix = 'WEB5_' + role.toUpperCase()
    const key = prefix + '_SOCKET'
    if (env[key] || (role==='custody' && env.WEB5_CUSTODY_URL)) return
    const path = base + '-' + suffix + '-ipc/s'
    const socket = relative(cwd,path)
    if (Buffer.byteLength(socket)>100) throw Error('Choose a shorter DATA_DIR name.')
    const prior = lstatSync(path,{throwIfNoEntry:false})
    if (prior && (!prior.isSocket() || await socketOpen(path))) throw Error(role + ' socket already in use for this DATA_DIR.')
    const childEnv:Env = {
      PATH:env.PATH, [key]:socket, [prefix+'_DIR']:env[prefix+'_DIR'] || base+'-'+suffix
    }
    for (const name of ['_STORE_KEY','_PIN','_PIN_FILE']) {
      const k = prefix+name
      if (env[k]) childEnv[k] = env[k]
    }
    spawn(role,childEnv)
    env[key] = socket
    // A long absolute path is valid for stat even when the Unix socket
    // connection has to use a relative path in the child.
    await waitFor(role,async()=>{
      const current = lstatSync(path,{throwIfNoEntry:false})
      return !!current?.isSocket() && (!prior || prior.ino!==current.ino || prior.ctimeMs!==current.ctimeMs)
    })
  }
  const abort = () => { void close() }
  process.on('SIGTERM',abort)
  process.on('SIGINT',abort)
  try {
    await startPrivate('custody','signer')
    await startPrivate('witness','witness')
    for (const name of ['CUSTODY','WITNESS']) {
      delete env['WEB5_'+name+'_STORE_KEY']
      delete env['WEB5_'+name+'_DIR']
    }
    spawn('serve',env)
    await waitFor('Zweb API',()=>probe(local,'/api/ready','ready',true))
    if (stopped) throw failure ?? Error('Startup cancelled.')
    const exited = Promise.all(children.map(c=>c.exited)).then(()=>{
      if (failure) throw failure
    })
    return {url,owned:true,close,exited}
  } catch (error) {
    await close()
    throw error
  } finally {
    process.off('SIGTERM',abort)
    process.off('SIGINT',abort)
  }
}
