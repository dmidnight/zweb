// Finite abstraction per compiled action. Each worker retains at most one
// delivered grant. Worker and receiver histories survive a writer restart.
// The instrumentation ('bad') is separate from the epoch equality guard.
export function explore(steps:readonly {id:string,requires:readonly string[]}[],bound=8,{mutant}:{mutant?:'no-epoch'|'no-dedup'}={}){
  if(!Number.isInteger(bound)||bound<4||bound>12)throw Error('Depth must be 4–12')
  const masks=new Map<string,bigint>()
  for(const [i,step] of steps.entries()){
    let mask=1n<<BigInt(i)
    for(const dep of step.requires){
      const parent=masks.get(dep)
      if(parent===undefined)throw Error('Dependency order violation')
      mask |= parent
    }
    masks.set(step.id,mask)
  }
  const root={a:0,b:0,bad:0,epoch:1,partition:false,paused:false,incident:false,
    received:false,confirmed:false,restoring:false}
  const key=(s:typeof root)=>JSON.stringify(s)
  const seen=new Set([key(root)]), queue=[{s:root,path:[] as string[]}]
  const hits=new Set<string>(), examples:Record<string,string[]>={}
  let transitions=0
  for(let i=0;i<queue.length;i++){
    const {s,path}=queue[i]
    if(path.length>=bound)continue
    function edge(label:string,delta:Partial<typeof root>,violation?:string|null){
      transitions++
      const next={...s,...delta}
      const trace=[...path,label]
      if(violation)throw Object.assign(Error(violation+' via '+trace.join(' → ')),{counterexample:trace})
      if(!hits.has(label)){hits.add(label);examples[label]=trace}
      const k=key(next)
      if(!seen.has(k)){seen.add(k);queue.push({s:next,path:trace})}
    }
    // Collapse all prior epochs into stale grants; lagging worker snapshots
    // can never become current again. Epoch 3 represents all later generations.
    const invalidate=()=>({epoch:Math.min(3,s.epoch+1),a:s.a?-1:0,b:s.b?-1:0,
      bad:(s.a?1:0)|(s.b?2:0)})
    edge(s.partition?'heal':'partition',{partition:!s.partition})
    edge(s.paused?'resume':'pause',{paused:!s.paused})
    edge('restart',{restoring:true,...invalidate()})
    if(s.restoring&&!s.partition)edge('recover',{restoring:false})
    for(const event of ['revoke','expire','correct'])edge(event,invalidate())
    if(s.incident&&!s.partition)edge('reconcile',{incident:false,confirmed:s.received})
    for(const [worker,bit] of [['a',1],['b',2]] as const){
      if(s[worker])edge('drop-'+worker,{[worker]:0,bad:s.bad&~bit})
      if(s.partition||s.restoring||s.paused)continue
      if(!s.received&&!s.incident)edge('lease-'+worker,{[worker]:s.epoch,bad:s.bad&~bit})
      if(!s[worker])continue
      if(s[worker]!==s.epoch&&mutant!=='no-epoch'){edge('reject-stale',{});continue}
      if((s.received||s.incident)&&mutant!=='no-dedup'){edge('reject-duplicate',{});continue}
      const fault=s.bad&bit?'Stale grant accepted':s.received?'Receiver applied twice':null
      edge('commit-'+worker,{received:true,confirmed:true},fault)
      edge('lost-ack',{received:true,incident:true},fault)
    }
  }
  for(const label of ['commit-a','commit-b','correct','restart','recover','expire','revoke',
    'partition','heal','lost-ack','reconcile','reject-stale','reject-duplicate','pause','resume'])
    if(!hits.has(label))throw Error('Missing interleaving '+label)
  const actionSlices=steps.map((step,i)=>{
    const slate=[...masks].filter(([,mask])=>Boolean(mask&(1n<<BigInt(i)))).map(([name])=>name)
    return {correction:step.id,invalidated:slate}
  })
  return {bound,workers:2,receiverKeys:1,states:seen.size,transitions,examples,actionSlices,
    scope:'One immutable operation per action, repeated generations collapsed into current / stale. Independent slices share the same transition graph. No distributed liveness claim.'}
}
