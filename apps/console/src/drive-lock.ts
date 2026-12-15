import type {Wallet} from './local-vault'

// A staged local transfer must keep its slot through the last part. Serialize
// commits from the UI and replica pulls, including writers in another tab.
// Older engines without Web Locks still serialize calls from this context.
const tails=new Map<string,Promise<void>>()
export async function withLocalMutation<T>(wallet:Pick<Wallet,'did'>,fn:()=>Promise<T>):Promise<T> {
  const name='zweb.local.drive/'+wallet.did
  if(globalThis.navigator?.locks)return navigator.locks.request(name,fn)
  const prior=tails.get(name)??Promise.resolve()
  const next=prior.then(fn)
  const done=next.then(()=>{},()=>{})
  tails.set(name,done)
  try{return await next}
  finally{if(tails.get(name)===done)tails.delete(name)}
}
