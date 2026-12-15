import {createRoot} from 'react-dom/client'
import {lazy,Suspense} from 'react'
import './base.css'

const hosted=location.pathname==='/workspace/'||location.pathname==='/workspace'
// Keep links to the existing organization tools working. Opening a local
// wallet must never probe or automatically adopt an application session.
const workspaceRoutes=new Set(['home','market','proofs','lease','web-identity','credentials','federation',
 'founding','agents','vault','resources','treasuries','adoption','assurance','migration','delivery',
 'cases','work','designer','governance','members','evidence'])
if(!hosted&&workspaceRoutes.has(location.hash.slice(2).split(/[/?]/,1)[0])){
 location.replace('/workspace/'+location.hash)
}else{
 const App=hosted?lazy(()=>import('./HostedWorkspace')):lazy(()=>import('./LocalWallet'))
 createRoot(document.getElementById('root')!).render(<Suspense fallback={<main role="status">Opening Zweb…</main>}><App/></Suspense>)
 if(!hosted)void installClient().catch(()=>{
  // A static distribution without worker support can still use local keys.
  const notice=document.createElement('p')
  notice.setAttribute('role','status')
  notice.textContent='This browser could not save the app for offline use. Keep a copy of the app available before disconnecting.'
  document.body.append(notice)
 })
}

async function installClient(){
 if(!('serviceWorker' in navigator))throw Error('Offline installation unavailable.')
 const registration=await navigator.serviceWorker.register('/wallet-worker.js',{scope:'/',updateViaCache:'none'})
 if(registration.active)return
 const worker=registration.installing??registration.waiting
 if(!worker)throw Error('Incomplete installation.')
 await new Promise<void>((resolve,reject)=>{
  const changed=()=>{
   if(worker.state==='redundant')reject(Error('Static files could not be verified.'))
   else if(worker.state==='activated')resolve()
   else return
   worker.removeEventListener('statechange',changed)
  }
  worker.addEventListener('statechange',changed)
  changed()
 })
}
