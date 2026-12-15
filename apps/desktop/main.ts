import {homedir} from 'node:os'
import {dirname,join,resolve} from 'node:path'
import {launchLocal} from '../../scripts/local.ts'
import {browserPath,checkWallet,hostedOrigin,localOrigin,privateDirectory,profileName,windowArgs} from './window.ts'

async function main() {
  const check = process.argv.includes('--check')
  const browser=browserPath()
  const packaged=Bun.isStandaloneExecutable
  const app=dirname(process.execPath)
  const root=packaged?resolve(app,'../Resources'):resolve(import.meta.dir,'../..')
  const home=privateDirectory(resolve(process.env.WEB5_DESKTOP_HOME || join(homedir(),'Library','Application Support','Zweb Desktop')))
  // Only this explicit setting opts into a remote service. Never launch a
  // replacement local wallet when a configured service cannot be reached.
  const configured=process.env.ZWEB_DESKTOP_ORIGIN
  const server=configured===undefined?await launchLocal({
    root,
    dataDir:join(home,'service'),
    ...(packaged ? {build:false,binary:join(app,'zweb-node')} : {}),
  }):undefined
  try {
    const origin=server?localOrigin(server.url):hostedOrigin(configured??'')
    await checkWallet(origin)
    if (check) {
      console.log('Desktop console is ready at '+origin)
      return
    }
    const profile=privateDirectory(join(home,profileName(origin)))
    const window=Bun.spawn([browser,...windowArgs(origin,profile,configured)],{
      stdin:'ignore',stdout:'ignore',stderr:'ignore',
      env:{HOME:homedir(),LOGNAME:process.env.LOGNAME,USER:process.env.USER,PATH:'/usr/bin:/bin:/usr/sbin:/sbin',TMPDIR:process.env.TMPDIR},
    })
    const stop=()=>{
      if(window.exitCode!==null||window.signalCode)return
      window.kill('SIGTERM')
      const force=setTimeout(()=>{if(window.exitCode===null&&!window.signalCode)window.kill('SIGKILL')},5000)
      void window.exited.then(()=>clearTimeout(force))
    }
    process.once('SIGTERM',stop)
    process.once('SIGINT',stop)
    try {
      const end=await Promise.race([window.exited.then(code=>({code})),...(server?.owned ? [server.exited.then(()=>{throw Error('Local wallet service stopped.')})] : [])])
      if (end.code!==0 && window.signalCode===null) throw Error('Desktop browser could not open the wallet window.')
    } finally {
      process.off('SIGTERM',stop)
      process.off('SIGINT',stop)
      stop()
      await window.exited
    }
  } finally { await server?.close() }
}

await main()
