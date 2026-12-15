import type {LocalSource} from './drive-sync'
import type {LocalTransfer} from './drive-transfer'
import {local,localScope} from './local-records'
import type {Wallet} from './local-vault'

type LocalDrive=LocalSource&LocalTransfer&{
  key:()=>Promise<CryptoKey>
}

// Keep the same receipt and streaming checks for local and hosted storage.
// For a DID wallet every operation targets the device, including key lookup
// and consent. Provider replication is independent of this adapter.
export function localDrive(wallet:Wallet):LocalDrive {
  return {
    scope:()=>localScope(wallet),
    list:body=>local(wallet,'list',body),
    read:body=>local(wallet,'read',body),
    readMany:body=>local(wallet,'read',body),
    send:(action,body)=>local(wallet,action,body),
    confirm:digest=>wallet.confirm(digest),
    async key(){
      if(wallet.locked)throw Error('Unlock your wallet to access storage.')
      return crypto.subtle.importKey('raw',wallet.files,'AES-GCM',false,['encrypt','decrypt'])
    }
  }
}
