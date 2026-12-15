import {hash} from '../../../packages/kernel/index.ts'

// A device may see the same DID through more than one wallet account.
export const pin=(did:string)=>'zweb.solo/'+hash(did)
