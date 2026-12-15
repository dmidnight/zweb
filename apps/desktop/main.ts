import {homedir} from 'node:os'
import {dirname,join,resolve} from 'node:path'
import {launchLocal} from '../../scripts/local.ts'
import {browserPath,checkWallet,hostedOrigin,localOrigin,privateDirectory,profileName,windowArgs} from './window.ts'
import {desktopPorts,serveClient} from './window-static.ts'

async function application(home:string,check:boolean){
  const configured=process.env.ZWEB_DESKTOP_ORIGIN
  if(configured!==undefined){
    const origin=hostedOrigin(configured)
    return {origin,profile:profileName(origin),workspace:true,close:async()=>{},exited:undefined}
  }
  const packaged=Bun.isStandaloneExecutable
  const app=dirname(process.execPath)
  const root=packaged?resolve(app,'../Resources'):resolve(import.meta.dir,'../..')
  if(process.argv.includes('--workspace')){
    // Explicit access to previous SQLite workspaces or a running Compose
    // node, with exactly the original origin, profile and private directory.
    const server=await launchLocal({
      root,dataDir:join(home,'service'),
      ...(packaged ? {build:false,binary:join(app,'zweb-node')} : {})
    })
    try{
      const origin=localOrigin(server.url)
      return {origin,profile:profileName(origin),workspace:true,close:server.close,
        exited:server.owned?server.exited:undefined}
    }catch(error){
      await server.close()
      throw error
    }
  }
  if(!packaged){
    const result=Bun.spawnSync([process.execPath,'--no-env-file','apps/console/build.ts'],
      {cwd:root,stdout:'inherit',stderr:'inherit',stdin:'ignore'})
    if(!result.success)throw Error('Could not build the local wallet assets.')
  }
  const {node,port}=desktopPorts(process.env)
  // Ephemeral ports are for the disposable startup check only. Desktop
  // unlocks depend on a stable origin and an unchanged browser profile.
  const server=serveClient(root,node,check&&process.env.ZWEB_DESKTOP_PORT===undefined?0:port)
  // Workspace profiles retain their original names. Browser cookies can
  // cross ports on localhost and app-mode windows sharing a browser process
  // can outlive the launcher that owns the listener. Isolate the wallet.
  return {origin:server.origin,profile:'profile-wallet-'+port,workspace:false,close:server.close,exited:undefined}
}

async function main() {
  const check=process.argv.includes('--check')
  const browser=browserPath()
  const home=privateDirectory(resolve(process.env.WEB5_DESKTOP_HOME || join(homedir(),'Library','Application Support','Zweb Desktop')))
  const app=await application(home,check)
  try {
    await checkWallet(app.origin,fetch,app.workspace)
    if (check) {
      console.log('Desktop '+(app.workspace?'workspace':'wallet')+' is ready at '+app.origin)
      return
    }
    const profile=privateDirectory(join(home,app.profile))
    const window=Bun.spawn([browser,...windowArgs(app.origin,profile,process.env.ZWEB_DESKTOP_ORIGIN,app.workspace)],{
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
      const end=await Promise.race([window.exited.then(code=>({code})),...(app.exited?[app.exited.then(()=>{throw Error('Local workspace stopped.')})]:[])])
      if (end.code!==0 && window.signalCode===null) throw Error('Desktop browser could not open the wallet window.')
    } finally {
      process.off('SIGTERM',stop)
      process.off('SIGINT',stop)
      stop()
      await window.exited
    }
  } finally {await app.close()}
}

await main()
