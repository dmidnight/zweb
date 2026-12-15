import {catalog,discover,type Filter} from '../packages/marketplace/index.ts'

const [mode,file,node,...extra]=Bun.argv.slice(2)
if(!file||extra.length||!(mode==='catalog'&&!node||mode==='discover'&&node)) {
  console.error('Usage: bun scripts/market.ts catalog POLICY.json | discover POLICY.json http://localhost:4180')
  process.exit(2)
}
try {
  const policy:Filter=await Bun.file(file).json()
  const result=mode==='catalog'?{offers:await catalog(policy)}:
    await discover({node,token:Bun.env.ZWEB_DISCOVERY_TOKEN??''},policy)
  console.log(JSON.stringify(result))
} catch {
  console.error('Marketplace lookup failed. Check the pinned policy, service and discovery configuration.')
  process.exitCode=1
}
