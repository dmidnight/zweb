// Deterministic selection *after* verification of the authority and peer transcripts.
// Wire offers cannot inject a suite, change the local order or authorize an action.
type Offer={epoch:number, audience:string, challenge:string, purpose:string, supported:string[]}
type Policy={epoch:number, audience:string, challenge:string, purpose:string, allowed:string[], required:string[]}
function valid(name:string){
  return typeof name==='string' && /^[a-z][a-z0-9.-]{0,90}\/[1-9][0-9]{0,8}#sha256:[a-f0-9]{64}$/.test(name)
}
function check(value:unknown):asserts value{
  if(!value)throw Error('Unsupported or stale protocol selection')
}
function list(names:string[]){
  check(Array.isArray(names)&&names.length<=64&&new Set(names).size===names.length&&names.every(valid))
}
export function selectProfile(policy:Policy,offers:Offer[]){
  check(Number.isSafeInteger(policy.epoch)&&policy.epoch>0)
  for(const name of [policy.audience,policy.challenge,policy.purpose])check(typeof name==='string'&&name.length>0&&name.length<=512)
  list(policy.allowed)
  list(policy.required)
  check(Array.isArray(offers)&&offers.length>0&&offers.length<=32)
  for(const offer of offers){
    check(offer && Object.keys(offer).length===5 && offer.epoch===policy.epoch && offer.purpose===policy.purpose &&
      offer.audience===policy.audience && offer.challenge===policy.challenge)
    list(offer.supported)
    check(policy.required.every(r=>offer.supported.includes(r)))
  }
  const chosen=policy.allowed.find(id=>offers.every(o=>o.supported.includes(id)))
  check(chosen)
  return chosen
}
