import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {test} from 'bun:test'

// Toy one-event groups in one realm, one grant and one duty. The caller
// independently pins the entire history digest, standing in for a witness.
// This is a coverage example, not a Merkle proof or JWS verifier.
type Group = [number,string]
const digest = (groups:Group[]) => createHash('sha256').update(JSON.stringify(groups)).digest('hex')
function observe(groups:Group[], pinned:{size:number,root:string}) {
  if (groups.length < pinned.size) return 'incomplete'
  if (groups.length !== pinned.size || digest(groups)!==pinned.root) return 'invalid'
  let active=false, atDecision
  for (const [index,[position,kind]] of groups.entries()) {
    if (index!==position) return 'invalid'
    switch(kind) {
      case 'appoint': active=true; break
      case 'revoke': active=false; break
      case 'approve': atDecision=active; break
      case 'unrelated': break
      default: return 'incomplete'
    }
  }
  return {atDecision,now:active}
}
test('authority · hidden revocation, forged replacement and later revocation are distinct',()=>{
  for(const revokeAt of [15,21]) {
    const events:Group[]=Array.from({length:22},(_,i)=>[i,i===10?'appoint':
      i===revokeAt?'revoke':i===20?'approve':'unrelated'])
    const head={size:events.length,root:digest(events)}
    assert.deepEqual(observe(events,head),{atDecision:revokeAt>20,now:false})
    assert.equal(observe(events.filter(([i])=>i!==revokeAt),head),'incomplete')
    const changed=structuredClone(events)
    changed[revokeAt][1]='unrelated'
    assert.equal(observe(changed,head),'invalid')
  }
})

// First-party exception only. Approved capabilities come from a pinned registry.
// Cycles and unclassified effects cannot establish low risk in this fixture.
function firstParty(
  realm:{mode:string,owner:string,kinds:Record<string,string>},
  revision:{signer:string,family:string,root:string},
  registry:Record<string,{operation:string,invokes:string[]}>
) {
  if (realm.mode!=='self-managed'||realm.owner!==revision.signer||
      realm.kinds[revision.signer]!=='person'||revision.family!=='notes') return false
  function eligible(id:string,path:string[]=[]):boolean {
    if (!Object.hasOwn(registry,id)||path.includes(id)) return false
    const {operation,invokes}=registry[id]
    return operation==='internal-reversible' && Array.isArray(invokes) &&
      invokes.every(next=>eligible(next,[...path,id]))
  }
  return eligible(revision.root)
}
test('publication · disclosed owner signature limited to preapproved internal closure',()=>{
  const realm={owner:'ian',mode:'self-managed',kinds:{ian:'person',assistant:'agent'}}
  const revision={signer:'ian',family:'notes',root:'classify'}
  const local={operation:'internal-reversible',invokes:[]}
  const registry={classify:{...local,invokes:['index']},index:local}
  assert(firstParty(realm,revision,registry))
  assert(!firstParty({...realm,mode:'governed'},revision,registry))
  assert(!firstParty(realm,{...revision,signer:'assistant'},registry))
  for(const family of ['K','G','spending','unknown'])
    assert(!firstParty(realm,{...revision,family},registry))
  for(const index of [{...local,operation:'publish'}, {...local,invokes:['classify']},
    {...local,invokes:['missing']},{...local,operation:'change-access'}])
    assert(!firstParty(realm,revision,{...registry,index}))
})
