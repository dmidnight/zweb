// No network reads, no automatic enrollment of reviewers, no private evidence
// in the output. A green test is never sufficient for independent acceptance.
import {createPublicKey, verify} from 'node:crypto'
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {launchGaps} from './launch.ts'
import {installed} from './deployment.ts'
import {evaluateAvailability} from './availability.ts'
import {root, sha, source, mandatory, gateChecks, fieldGaps, type Source, type Qualification} from './qualification.ts'

const hex = /^[a-f0-9]{64}$/
const gates = Object.keys(gateChecks)
export function assess(current:Source, report?:Qualification) {
  const results = new Map<string,number>()
  const status = (state:string) => ({state,results})
  if (!report) return status('missing')
  if (!report.source || report.source.digest !== current.digest || report.source.commit !== current.commit)
    return status('stale')
  if (!Array.isArray(report.checks)) return status('invalid')
  for (const check of report.checks) {
    if (!check || mandatory[results.size] !== check.name || !Number.isSafeInteger(check.exit)
      || !Number.isSafeInteger(check.durationMs) || check.durationMs < 0 || !hex.test(check.logDigest)) {
      results.clear()
      return status('invalid')
    }
    results.set(check.name,check.exit)
  }
  if ([...results.values()].some(exit => exit !== 0)) return status('failed')
  if (report.passed !== true) return status('incomplete')
  if (report.release !== true) return status('development')
  if (results.size !== mandatory.length) return status('incomplete')
  if (current.dirty || report.source.dirty !== false) return status('dirty')
  return status('passed')
}

export type Binding = {commit:string, report:string, manifest:string, image:string}
export type Review = Binding & {profile:string, gate:string, evidence:string, issued:number, expires:number, decision:string}
function publicPin(pem:string) {
  if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw Error('Expected a public key')
  const key = createPublicKey(pem)
  if (key.asymmetricKeyType !== 'ed25519') throw Error('Only Ed25519 reviewer keys are accepted')
  return {key, id:sha(key.export({format:'der',type:'spki'}))}
}
export function verifyReview(gate:string, binding:Binding, releaseKey:string, reviewer:string,
    statement:Buffer, signature:Buffer, evidence:Buffer, now:number) {
  const signer = publicPin(reviewer)
  if (signer.id === publicPin(releaseKey).id || !verify(null,statement,signer.key,signature)) return false
  const r:Review = JSON.parse(statement.toString())
  if (gate === 'operations') {
    const availability = evaluateAvailability(JSON.parse(evidence.toString()),now * 1000)
    if (availability.status !== 'passed' || availability.freeze || availability.image !== binding.image || availability.deployment !== 'sha256:'+binding.manifest) return false
  }
  if (gate === 'settlement') {
    const payment = JSON.parse(evidence.toString())
    const checked = Date.parse(payment.checkedAt)
    if (payment.profile !== 'zweb.settlement-recheck/1' || payment.network !== 'zcash:mainnet' ||
      payment.ok !== true || payment.runtime !== read('backend/runtime.digest').toString().trim() ||
      typeof payment.batchSha256 !== 'string' || !hex.test(payment.batchSha256) || payment.receipts !== 4 || payment.passes !== 2 || payment.matchingRetries !== 4 || payment.consecutiveLeasePeriods !== 2 ||
      !Number.isFinite(checked) || new Date(checked).toISOString() !== payment.checkedAt || checked > (now+1)*1000 || checked < (now-86400)*1000) return false
  }
  return Object.keys(r).length === 10 && gates.includes(gate) && r.profile === 'zweb.review/1' && r.gate === gate && r.decision === 'approved'
    && r.commit === binding.commit && r.report === binding.report && r.manifest === binding.manifest
    && r.image === binding.image && evidence.length > 0 && r.evidence === sha(evidence)
    && Number.isSafeInteger(r.issued) && Number.isSafeInteger(r.expires)
    && r.issued <= now && r.expires > now && r.expires - r.issued <= 30*86400
}

const read = (path:string) => readFileSync(resolve(root,path))
function main() {
  const here = source()
  const out = join(root,'.local/qualification')
  mkdirSync(out,{recursive:true,mode:0o700})
  const path = join(out,'report.json')
  const reportBytes = existsSync(path) ? read(path) : undefined
  const report = reportBytes && JSON.parse(reportBytes.toString())
  const {state,results} = assess(here,report)
  const bind:Binding = {commit:here.commit,report:reportBytes ? sha(reportBytes) : '',manifest:'',image:''}
  const reviewed = new Set<string>()
  let signed = false
  const release = resolve(root, Bun.env.WEB5_RELEASE_DIR || '.local/release')
  const manifestPath = join(release,'manifest.json')
  if (state === 'passed' && existsSync(manifestPath)) {
    const bytes = read(manifestPath)
    const m = JSON.parse(bytes.toString())
    if (m.report === bind.report && m.commit === here.commit && m.dirty === false && /^sha256:[a-f0-9]{64}$/.test(m.imageId)) {
      bind.manifest = sha(bytes)
      bind.image = m.imageId
      const pins = Bun.env.ZWEB_REVIEW_PINS
      if (pins && pins.startsWith('/')) {
        const releasePin = resolve(pins,'release.pem')
        signed = Bun.spawnSync([process.execPath,'--no-env-file','scripts/attest.ts','verify',releasePin,bind.manifest],
          {cwd:root,stdin:'ignore',env:{...process.env, WEB5_RELEASE_DIR:release}}).success
        const used = new Map<string,string>()
        if (signed) for (const gate of gates) {
          try{
            const id=publicPin(read(join(pins,gate+'.pem')).toString()).id
            const other=used.get(id)
            if(other){reviewed.delete(other);continue}
            used.set(id,gate)
          }catch{continue}
          const base = join(release,'reviews',gate)
          if (!existsSync(base+'.json')) continue
          try {
            if (verifyReview(gate,bind,read(releasePin).toString(),read(join(pins,gate+'.pem')).toString(),
              read(base+'.json'),read(base+'.sig'),read(base+'.evidence'),Math.floor(Date.now()/1000))) reviewed.add(gate)
          } catch { /* Malformed or unpinned evidence cannot grant approval. */ }
        }
      }
    }
  }
  const matrix = read('docs/local-coverage.md').toString().split('\n')
  const rows = gates.map(gate => {
    const checks = gateChecks[gate]
    const gap = fieldGaps[gate] ?? matrix.find(line => line.startsWith('| '+gate+' |'))?.split('|')[3]?.trim()
    if (!gap || !checks.every(check => mandatory.includes(check))) throw Error('Missing mapping for '+gate)
    const automated = checks.some(c => results.has(c) && results.get(c) !== 0) ? 'failed'
      : checks.every(c => results.get(c) === 0) ? 'passed' : 'unverified'
    return {gate,checks,automated,independent:reviewed.has(gate) ? 'verified' : 'required',gap}
  })
  let deployed = false
  if(bind.image && (Bun.argv.includes('--require-production') || reviewed.size === gates.length)){
    try{installed(bind.image); deployed=true}catch{ /* offline or mismatched deployment */ }
  }
  const protocolGaps=launchGaps()
  const ready = protocolGaps.length===0 && state === 'passed' && signed && reviewed.size === gates.length && deployed
  const summary = {profile:'zweb.readiness/1',ready,deployed,protocolGaps,source:here,binding:bind,qualification:state,
    completed:results.size,expected:mandatory.length,signed,reviewed:reviewed.size,rows}
  const markdown = [
    '# Zweb production readiness','',
    '**'+(ready?'All required evidence verified':'Production blocked')+'** · '+here.commit.slice(0,12),
    '', 'Qualification '+state+' ('+results.size+'/'+mandatory.length+' checks recorded). Live deployment verified '+deployed+'. Signed release verified '+signed+'. Independent approvals '+reviewed.size+'/'+gates.length+'.',
    '', 'Post-quantum launch obligations still open ('+protocolGaps.length+')', '',
    ...protocolGaps.map(g=>'- '+g.name+' — '+g.requirement),
    '', 'Each automated result covers only the named checks. Reviewers must verify the full acceptance conditions and external evidence.',
    '', '| Gate | Automated | Independent | Checks | Required review |','| --- | --- | --- | --- | --- |',
    ...rows.map(r=>'| '+[r.gate,r.automated,r.independent,r.checks.join(', '),r.gap.replace(/\[([^\]]+)\]\([^)]+\)/g,'$1')].join(' | ')+' |'),''
  ].join('\n')
  writeFileSync(join(out,'readiness.json'),JSON.stringify(summary,null,2)+'\n')
  writeFileSync(join(out,'readiness.md'),markdown)
  console.log(Bun.argv.includes('--json') ? JSON.stringify(summary) : markdown)
  if ((Bun.argv.includes('--require-production') && !ready) ||
      (Bun.argv.includes('--require-qualification') && state !== 'passed')) process.exitCode = 1
}
if (import.meta.main) main()
