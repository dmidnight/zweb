import {homedir} from 'node:os'
import {dirname,join,resolve} from 'node:path'
import {launchLocal} from '../../scripts/local.ts'
import {browserPath,localOrigin,privateDirectory,windowArgs} from './window.ts'

async function main() {
  const check = process.argv.includes('--check')
  const browser=browserPath()
  const packaged=Bun.isStandaloneExecutable
  const app=dirname(process.execPath)
  const root=packaged?resolve(app,'../Resources'):resolve(import.meta.dir,'../..')
  const home=privateDirectory(resolve(process.env.WEB5_DESKTOP_HOME || join(homedir(),'Library','Application Support','Web5 Desktop')))
  const server=await launchLocal({
    root,
    dataDir:join(home,'service'),
    ...(packaged ? {build:false,binary:join(app,'zweb-node')} : {}),
  })
  try {
    const origin=localOrigin(server.url)
    const response=await fetch(origin+'/',{redirect:'error',signal:AbortSignal.timeout(5000)})
    if (!response.ok || !response.headers.get('content-type')?.includes('text/html'))
      throw Error('Wallet console failed to load.')
    await response.body?.cancel()
    if (check) {
      console.log('Desktop console is ready at '+origin)
      return
    }
    const profile=privateDirectory(join(home,'profile-'+new URL(origin).port))
    const window=Bun.spawn([browser,...windowArgs(origin,profile)],{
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
      const end=await Promise.race([window.exited.then(code=>({code})),...(server.owned ? [server.exited.then(()=>{throw Error('Local wallet service stopped.')})] : [])])
      if (end.code!==0 && window.signalCode===null) throw Error('Desktop browser could not open the wallet window.')
    } finally {
      process.off('SIGTERM',stop)
      process.off('SIGINT',stop)
      stop()
      await window.exited
    }
  } finally { await server.close() }
}

await main()
