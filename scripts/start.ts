import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { launchLocal } from './local.ts'

async function execute(...cmd:string[]) {
  const proc = Bun.spawn(cmd, {stdin:'ignore', stdout:'pipe',stderr:'inherit'})
  const [code,output] = await Promise.all([proc.exited,new Response(proc.stdout).text()])
  if (code!==0) throw Error(cmd[0] + ' exited with status ' + code)
  return output.trim()
}

interface Device {
  udid:string
  name:string
  state:string
  deviceTypeIdentifier?:string
}

async function openPhone(url:string) {
  const simctl = (...args:string[]) => execute('xcrun','simctl',...args)
  const inventory:{devices:Record<string, Device[]>} = JSON.parse(await simctl('list','devices','available','--json'))
  const phones = Object.entries(inventory.devices)
    .filter(([runtime])=>runtime.includes('.iOS-'))
    .sort(([a],[b])=>b.localeCompare(a,'en',{numeric:true}))
    .flatMap(([,list])=>list.filter(d=>d.deviceTypeIdentifier?.includes('.iPhone-')))
  const phone = phones.find(d=>d.state==='Booted') ?? phones[0]
  if (!phone) throw Error('No iPhone runtime installed')
  if (phone.state==='Shutdown') await simctl('boot',phone.udid)
  await simctl('bootstatus',phone.udid,'-b')
  const developer = process.env.DEVELOPER_DIR || await execute('xcode-select','-p')
  const viewer = ['../Applications/DeviceHub.app','Applications/Simulator.app']
    .map(path=>resolve(developer,path)).find(path=>existsSync(path))
  if (viewer) await execute('open',viewer)
  else await execute('open','-a','Simulator')
  await simctl('openurl',phone.udid,url)
  console.log('Opened in ' + phone.name)
}

async function launch(mode:string,url:string) {
  if (process.env.WEB5_NO_OPEN==='1') return
  if (mode==='simulator') {
    try { await openPhone(url); return }
    catch (e) { console.warn('iOS Simulator unavailable (' + String(e) + '). Opening the browser.') }
  }
  try {
    await execute(process.platform==='darwin'?'open':'xdg-open',url)
  } catch {
    console.warn('Open the URL above in your browser.')
  }
}

async function main() {
  const mode = process.argv[2] ?? 'browser'
  if (mode==='wallet') {
    const {desktopPorts,serveClient}=await import('../apps/desktop/window-static.ts')
    const {port,node}=desktopPorts({ZWEB_DESKTOP_PORT:process.env.ZWEB_WALLET_PORT??'4281',PORT:process.env.PORT})
    const root=resolve(import.meta.dir,'..')
    if (['react','qr'].some(name=>!existsSync(resolve(root,'node_modules',name,'package.json'))))
      await execute(process.execPath,'--no-env-file','install','--frozen-lockfile')
    await execute(process.execPath,'--no-env-file',resolve(root,'apps/console/build.ts'))
    const client=serveClient(root,node,port)
    const stop=()=>{void client.close()}
    process.once('SIGINT',stop)
    process.once('SIGTERM',stop)
    console.log('Zweb standalone wallet at '+client.origin+'/')
    await launch('browser',client.origin+'/')
    return
  }
  if (!['browser','simulator'].includes(mode)) throw Error('Unknown launch mode')
  const service = await launchLocal()
  if (!service.owned) console.log('Using the running Zweb server.')
  const stop = () => { void service.close() }
  process.on('SIGINT',stop)
  process.on('SIGTERM',stop)
  try {
    const url = service.url + '/'
    console.log('Zweb local console at ' + url)
    await Promise.all([launch(mode,url),service.exited])
  } finally {
    process.off('SIGINT',stop)
    process.off('SIGTERM',stop)
    await service.close()
  }
}

main().catch((error:unknown)=>{
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
})
