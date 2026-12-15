// The browser verifies a local user-presence ceremony and operates its own
// encrypted vault. Neither local enrollment nor consent contacts a server.
import {commitment,create,verify as verifyHistory} from '../../../packages/identity/index.ts'
import {admin,deviceKey,genesis,verifyAuthority,type Authority} from '../../../packages/wallet/authority.ts'
import {stored as directoryPin} from '../../../packages/wallet/directory.ts'
import {registerPasskey,verifyPasskey} from './local-passkey'
import {checkSecrets,open,seal,vaultKey,wipe,wrappingKey,
  type Bytes,type Controls,type Profile,type Secrets,type VaultRecord} from './local-seal'

export type Wallet=Profile&Secrets&{
  readonly authority:Authority
  readonly priorEpochs?:Authority[]
  readonly usesPrf?:boolean
  readonly locked:boolean
  confirm:(reason:string)=>Promise<void>
  update:(authority:Authority)=>Promise<void>
  rotate:(authority:Authority,controller:Bytes,successor:Bytes)=>Promise<void>
  lock:()=>void
}

const database='zweb.local.vault/1'
const stale='The wallet changed in another tab. Unlock it again.'
const revoked='This device is no longer authorized by the wallet.'
const expired='Wallet installation expired or was canceled. Start again.'
function requireName(value:string){
  const name=value.trim().normalize('NFC')
  if(!name||name.length>80||/[\p{Cc}\p{Cf}]/u.test(name))throw Error('Use a display name of 1–80 characters.')
  return name
}
function indexed(){
  return new Promise<IDBDatabase>((resolve,reject)=>{
    const request=indexedDB.open(database,1)
    request.onupgradeneeded=()=>{
      const store=request.result.createObjectStore('wallets',{keyPath:'did'})
      store.createIndex('credential','passkey.id',{unique:true})
    }
    request.onsuccess=()=>resolve(request.result)
    request.onerror=()=>reject(Error('Allow persistent local storage to use this wallet.'))
  })
}

async function read<T>(request:(store:IDBObjectStore)=>IDBRequest<T>){
  const db=await indexed()
  try{
    return await new Promise<T>((resolve,reject)=>{
      const tx=db.transaction('wallets','readonly')
      const op=request(tx.objectStore('wallets'))
      tx.oncomplete=()=>resolve(op.result)
      tx.onabort=()=>reject(Error('The local wallet could not be read.'))
    })
  }finally{db.close()}
}
const stored=(did:string)=>read<VaultRecord|undefined>(store=>store.get(did))

// Complete asynchronous work before starting the transaction. Recheck the
// directory pin for a new profile or compare-and-swap an existing one. A
// second tab cannot roll back a policy or replace an existing device's keys.
async function persist(next:VaultRecord,previous:VaultRecord|undefined,active:()=>boolean,checkInstall?:()=>void){
  const db=await indexed()
  try{
    await new Promise<void>((resolve,reject)=>{
      const tx=db.transaction('wallets','readwrite')
      const store=tx.objectStore('wallets')
      tx.oncomplete=()=>resolve()
      tx.onabort=()=>reject(Error(tx.error?.name==='ConstraintError'?
        'This wallet or passkey is already stored on this device.':
        'Could not save the local wallet. Existing keys were preserved.'))
      if(!previous){
        checkInstall?.()
        if(!active()){reject(Error(expired));tx.abort();return}
        const add=store.add(next)
        add.onsuccess=()=>{
          if(!active()){reject(Error(expired));tx.abort()}
        }
        return
      }
      const get=store.get(previous.did)
      get.onsuccess=()=>{
        if(!active()||get.result?.revision!==previous.revision){
          reject(Error(stale));tx.abort();return
        }
        store.put(next)
      }
    })
  }finally{db.close()}
}

export async function profiles():Promise<Profile[]>{
  const rows=await read<VaultRecord[]>(store=>store.getAll())
  return rows.map(({name,did})=>({name,did}))
}

function validateControls(authority:Authority,keys:Secrets){
  checkSecrets(keys)
  if(keys.controller&&keys.successor){
    const solo=verifyHistory(authority.bundle)
    if(deviceKey(keys.controller)!==solo.keys.at(-1)||commitment(keys.successor)!==solo.next)
      throw Error('The controller or successor key does not match the signed DID history.')
  }
}

function activeDevice(authority:Authority,keys:Secrets,did:string){
  const {policy}=verifyAuthority(authority)
  validateControls(authority,keys)
  const own=deviceKey(keys.seed)
  if(policy.did!==did||!policy.devices.some(d=>d.key===own))throw Error(revoked)
}

function unlocked(row:VaultRecord,key:CryptoKey|undefined,keys:Secrets,initial:Authority,prior:Authority[]=[]):Wallet{
  let locked=false,busy=false
  let pinned=initial
  let view=structuredClone(pinned)
  const {name,did}=row
  const notify=(event:string)=>window.dispatchEvent(new CustomEvent(event,{detail:did}))
  const channel=typeof BroadcastChannel==='function'?new BroadcastChannel(database):undefined
  function check(){
    if(locked)throw Error('Unlock this wallet first.')
  }
  function lock(){
    if(locked)return
    locked=true
    key=undefined
    wipe(keys)
    channel?.close()
    notify('zweb-wallet-locked')
  }
  async function exclusive(task:()=>Promise<void>){
    check()
    if(busy)throw Error('Finish the current wallet operation before continuing.')
    busy=true
    try{
      await task()
      check()
    }finally{busy=false}
  }
  // A signed change in another open tab requires unlocking the newer state.
  // Never accept authority or key material over the notification channel.
  if(channel)channel.onmessage=({data})=>{
    if(data===did)void stored(did).then(current=>{
      if(current?.revision!==row.revision&&!busy)lock()
    },lock)
  }
  async function save(next:VaultRecord){
    check()
    try{await persist(next,row,()=>!locked)}
    catch(error){lock();throw error}
    check()
    row=next
    channel?.postMessage(did)
  }
  async function confirm(reason:string){
    return exclusive(async()=>{
      if(!reason.trim())throw Error('A specific wallet action is required.')
      const {passkey,prf}=await verifyPasskey(row.passkey,reason)
      const fresh=await vaultKey(location.origin,row.wrap,{did,name,passkey},prf)
      check()
      // Prove the returned PRF (if supported) opens this exact envelope.
      const decoded=await open(location.origin,row,fresh)
      try{
        check()
        await save(await seal(location.origin,row.wrap,fresh,{did,name,passkey},decoded.authority,decoded.keys,decoded.prior))
      }finally{wipe(decoded.keys)}
    })
  }
  async function replace(proposed:Authority,controls?:Controls){
    return exclusive(async()=>{
      const next=structuredClone(proposed)
      const {policy,digest}=verifyAuthority(next,pinned)
      const old=verifyAuthority(pinned)
      const rotated=policy.head!==old.policy.head
      if(controls&&!rotated)throw Error('Controller rotation must advance the signed DID history.')
      if(digest===old.digest)return
      const authorized=policy.devices.some(device=>device.key===deviceKey(keys.seed))
      if(controls&&!authorized)throw Error('The rotation would leave this device without access.')
      // A rotation learned from a replica invalidates old control secrets.
      // It never supplies their replacements.
      const replacement=rotated?{seed:keys.seed,files:keys.files,...controls}:keys
      validateControls(next,replacement)
      const epochs=rotated?[...prior,pinned]:prior
      if(!key)throw Error('Unlock this wallet first.')
      await save(await seal(location.origin,row.wrap,key,row,next,replacement,epochs))
      if(rotated){
        keys.controller?.fill(0)
        keys.successor?.fill(0)
        keys.controller=controls?.controller.slice()
        keys.successor=controls?.successor.slice()
        prior=epochs
      }
      pinned=next
      view=structuredClone(next)
      if(!authorized){lock();throw Error(revoked)}
      notify('zweb-wallet-updated')
    })
  }
  async function rotate(authority:Authority,controller:Bytes,successor:Bytes){
    const material={controller:Uint8Array.from(controller),successor:Uint8Array.from(successor)}
    try{await replace(authority,material)}
    finally{wipe(material)}
  }
  return {name,did,usesPrf:row.passkey.prf,get seed(){return keys.seed},get files(){return keys.files},
    get controller(){return keys.controller},get successor(){return keys.successor},
    get authority(){return view},get priorEpochs(){return structuredClone(prior)},get locked(){return locked},
    confirm,update:authority=>replace(authority),rotate,lock}
}

export async function unlockWallet(did:string):Promise<Wallet>{
  const row=await stored(did)
  if(!row||row.did!==did)throw Error('No local wallet for this DID. Link this device first.')
  const {passkey,prf}=await verifyPasskey(row.passkey,'Unlock '+did)
  const key=await vaultKey(location.origin,row.wrap,row,prf)
  const {authority,keys,prior}=await open(location.origin,row,key)
  try{
    activeDevice(authority,keys,did)
    const next=await seal(location.origin,row.wrap,key,{name:row.name,did,passkey},authority,keys,prior)
    await persist(next,row,()=>true)
    return unlocked(next,key,keys,authority,prior)
  }catch(error){wipe(keys);throw error}
}

export async function installWallet(label:string,a:Authority,seed:Bytes,files:Bytes,controls?:Controls,
    isCurrent:()=>boolean=()=>true):Promise<Wallet>{
  const name=requireName(label),authority=structuredClone(a)
  const keys={seed:Uint8Array.from(seed),files:Uint8Array.from(files),
    controller:controls&&Uint8Array.from(controls.controller),successor:controls&&Uint8Array.from(controls.successor)}
  try{
    const did=authority.bundle.did
    activeDevice(authority,keys,did)
    // A previous lookup can constrain a private link or recovery even after
    // its endpoints expire. Recheck after enrollment in case another tab
    // advanced the checkpoint while the authenticator dialog was open.
    function checkPin(){
      const pin=directoryPin(did)
      if(pin)verifyHistory(authority.bundle,pin.descriptor.body.head)
    }
    checkPin()
    if(await stored(did))throw Error('This wallet already exists on this device. Its keys were preserved.')
    const wrap=await wrappingKey()
    if(!isCurrent())throw Error(expired)
    const {passkey,prf}=await registerPasskey(name,did)
    if(!isCurrent()){prf?.fill(0);throw Error(expired)}
    const binding={name,did,passkey}
    const key=await vaultKey(location.origin,wrap,binding,prf)
    const row=await seal(location.origin,wrap,key,binding,authority,keys)
    await persist(row,undefined,isCurrent,checkPin)
    return unlocked(row,key,keys,authority)
  }catch(error){wipe(keys);throw error}
}

export async function createWallet(label:string):Promise<Wallet>{
  const name=requireName(label)
  const fresh=()=>crypto.getRandomValues(new Uint8Array(32))
  const keys={seed:fresh(),files:fresh(),controller:fresh(),successor:fresh()}
  try{
    const history=create(keys.controller,keys.successor)
    const authority=genesis(history,keys.controller,[admin(deviceKey(keys.seed))])
    return installWallet(name,authority,keys.seed,keys.files,keys)
  }finally{wipe(keys)}
}
