import type {Book} from './index.ts'
type Receipt={realm:string,pin:string,count:number,head:string}
import {verify,hash} from './index.ts'

// The caller stores this small receipt independently from the server snapshot.
export function observe(book:Book<unknown>, previous?:Receipt|null):Receipt {
  const pin=previous?.pin??hash(book.publicKey)
  const result=verify(book,pin)
  if(!result.valid)throw Error(result.error)
  if(previous && (previous.realm!==book.realm || book.events[previous.count-1]?.digest!==previous.head))
    throw Error('History conflicts with this browser’s previous checkpoint. Updates blocked. Compare the export with a trusted receipt.')
  return {realm:book.realm,pin,count:book.events.length,head:book.head}
}
