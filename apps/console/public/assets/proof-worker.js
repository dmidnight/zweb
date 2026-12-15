import init,{execute} from './zweb_proofs.js'
self.onmessage=async ({data})=>{
 try{
  await init()
  self.postMessage({ok:true,result:JSON.parse(execute(JSON.stringify(data)))})
 }catch{self.postMessage({ok:false})}
}
