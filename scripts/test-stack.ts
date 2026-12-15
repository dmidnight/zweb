// Integration tests own a random Compose project. Never attach to an existing wallet.
import {randomBytes} from 'node:crypto'
import {resolve} from 'node:path'
import {createServer} from 'node:net'
import {once} from 'node:events'


export async function temporaryStack(){
 const socket=createServer()
 socket.listen(0,'127.0.0.1')
 await once(socket,'listening')
 const address=socket.address()
 await new Promise<void>(done=>socket.close(()=>done()))
 if(!address||typeof address==='string')throw Error('Missing ephemeral port')
 const port=address.port
 const name='w5test'+randomBytes(10).toString('hex')
 const env:Record<string,string|undefined>={PATH:process.env.PATH,HOME:process.env.HOME,PORT:String(port)}
 if(process.env.DOCKER_HOST)env.DOCKER_HOST=process.env.DOCKER_HOST
 const run=(...args:string[])=>{
   const result=Bun.spawnSync(['docker','compose','-p',name,'--env-file','/dev/null','-f','compose.yaml',...args],{
     env,stdin:'ignore',stdout:'inherit',stderr:'inherit',cwd:resolve(import.meta.dir,'..')})
   if(!result.success)throw Error('Test Compose project failed on '+args[0])
 }
 const close=()=>run('down','--volumes')
 try{
  run('up','-d','--build','--wait','--wait-timeout','240')
  const url='http://localhost:'+port
  if(!(await fetch(url+'/api/ready')).ok)throw Error('Stack unavailable')
  return {url,close,restart:()=>{run('restart','web');run('up','-d','--no-build','--wait','web')}}
 }catch(e){
  try{run('logs','--tail=12','web','custody','witness')}finally{close()}
  throw e
 }
}
