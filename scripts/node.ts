// Start the same wallet and storage authority with its P2P transport enabled.
// No public listener or third-party bootstrap is selected implicitly.
import {launchLocal} from './local.ts'
const service=await launchLocal({reuse:false,env:{
  ...Bun.env,ZWEB_NETWORK:'1',
  ZWEB_LISTEN:Bun.env.ZWEB_LISTEN??'/ip4/127.0.0.1/tcp/4001,/ip4/127.0.0.1/udp/4001/quic-v1'
}})
console.log('Zweb node running at '+service.url+'/workspace/#/network')
const stop=()=>void service.close()
process.once('SIGTERM',stop)
process.once('SIGINT',stop)
try{await service.exited}finally{await service.close()}
