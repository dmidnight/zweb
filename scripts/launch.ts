import registry from '../contracts/launch.json'
import {mandatory} from './qualification.ts'
export const surfaces=['identity','wallet','governance','discovery','storage','credentials','agents','payments','distribution'] as const
export function launchGaps(){
  if(registry.profile!=='zweb.launch/1'||registry.scope!=='full-reference'||!Number.isSafeInteger(registry.epoch)||registry.epoch<1)
    throw Error('Unrecognized public launch policy')
  const qualified:Record<string,string>=registry.qualifiedProfiles
  // A registry edit alone cannot promote a suite. Each surface needs a named
  // end-to-end release exercise in the mandatory plan and independent review.
  return surfaces.flatMap(name=>{
    const id=qualified[name]
    const label=registry.requirements[name]
    if(!label)throw Error('Missing launch obligation')
    return typeof id==='string' && /^zweb\.[a-z0-9.-]+\/[1-9][0-9]*#sha256:[a-f0-9]{64}$/.test(id)
      && mandatory.includes('pq-integration-'+name) ? [] : [{name,requirement:label}]
  })
}
if(import.meta.main){
  const gaps=launchGaps()
  console.log(JSON.stringify({scope:registry.scope,epoch:registry.epoch,gaps},null,2))
  if(gaps.length)process.exitCode=1
}
