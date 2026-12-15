import type {Actor} from './index.ts'
export const actors:(Actor&{name:string})[] = ([
 ['ian','Ian Mercer','person','owner board steward applicant designer buyer'],
 ['maya','Maya Chen','person','board steward examiner auditor reviewer appeals'],
 ['sol','Sol Okafor','person','board steward officer reconciler owner'],
 ['ada','Ada Foster','person','publisher appeals officer'],
 ['eli','Eli Park','person','director registrar reconciler'],
 ['june','June Brooks','person','applicant examiner buyer designer'],
 ['atlas','Atlas','agent','developer designer analyst'],
 ['sage','Sage','agent','reviewer analyst'],
 ['forge','Forge','system','runner compiler registry'],
 ['ledger','Ledger','system','cashier controller'],
 ['alex','Alex Morgan','person','member'],
 ['pat','Pat Rivera','person','member']
 ] as const).map(([id,name,kind,roles])=>({id,name,kind,roles:roles.split(' '),controller:id}))
