// Evaluate sanitized counter deltas. This never polls an account or publishes data.
import { readFileSync } from 'node:fs'

const minute = 60_000
const required = 30 * 24 * 60
const profile = 'zweb.availability/1'
type Counts = {
  commands: number
  definitive5s: number
  under750ms: number
  committed: number
  projected5s: number
  witnessed5m: number
  both: number
}
const fields = ['commands','definitive5s','under750ms','committed','projected5s','witnessed5m','both'] as const
function check(value: unknown): asserts value {
  if (!value) throw Error('Invalid availability export')
}
function row(value: unknown, keys: readonly string[]): Record<string,unknown> {
  check(value && typeof value === 'object' && !Array.isArray(value))
  const keysIn = Object.keys(value)
  check(keysIn.length === keys.length && keysIn.every(k => keys.includes(k)))
  return value as Record<string,unknown>
}
function count(value: unknown) {
  check(typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)
  return value
}
function instant(value: unknown) {
  check(typeof value === 'string' && Number.isFinite(Date.parse(value)))
  const timestamp = Date.parse(value)
  check(timestamp > 0 && new Date(timestamp).toISOString() === value)
  return timestamp
}
function digest(value: unknown) {
  check(typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value))
  return value
}

export function evaluateAvailability(input: unknown, now = Date.now()) {
  if (input === undefined) return {profile,status:'unknown' as const,freeze:true}
  const exportData = row(input,['profile','deployment','image','end','minutes','recoveries'])
  check(exportData.profile === profile)
  const deployment = digest(exportData.deployment)
  const image = digest(exportData.image)
  const end = instant(exportData.end)
  // Allow all events in the final bucket their full witness deadline.
  check(end % minute === 0 && end + 5 * minute <= now)
  const fresh = now - end <= 65 * minute
  const start = end - required * minute
  const minutes = exportData.minutes
  check(Array.isArray(minutes) && minutes.length <= required)
  const total: Counts = {commands:0,definitive5s:0,under750ms:0,committed:0,projected5s:0,witnessed5m:0,both:0}
  let previous = start - minute
  let hour = 0, peakHourMisses = 0
  const misses: number[] = []
  for (const item of minutes) {
    const m = row(item,['at',...fields])
    const at = instant(m.at)
    check(at >= start && at < end && at % minute === 0 && at > previous)
    if (at !== previous + minute) {
      misses.length = 0
      hour = 0
    }
    previous = at
    for (const key of fields) {
      total[key] += count(m[key])
      check(total[key] <= Number.MAX_SAFE_INTEGER / 10000)
    }
    const c = m as Counts
    check(c.definitive5s <= c.commands && c.under750ms <= c.definitive5s)
    check(c.projected5s <= c.committed && c.witnessed5m <= c.committed)
    check(c.both <= Math.min(c.projected5s,c.witnessed5m) && c.both >= c.projected5s + c.witnessed5m - c.committed)
    const lost = c.commands - c.definitive5s
    hour += lost
    misses.push(lost)
    if (misses.length > 60) hour -= misses.shift()!
    if (misses.length === 60) peakHourMisses = Math.max(peakHourMisses,hour)
  }

  const recoveries = exportData.recoveries
  check(Array.isArray(recoveries))
  const tested = new Set<string>()
  const failures = new Set<string>()
  for (const item of recoveries) {
    const r = row(item,['at','scope','lostAcknowledged','lostProtected','ordinaryLossMs','restoreMs','fenced','verified','evidence'])
    check(r.scope === 'zone' || r.scope === 'site')
    const at = instant(r.at)
    check(at <= now && typeof r.fenced === 'boolean' && typeof r.verified === 'boolean')
    digest(r.evidence)
    const lost = count(r.lostAcknowledged)
    const protectedLoss = count(r.lostProtected)
    const ordinary = count(r.ordinaryLossMs)
    const restore = count(r.restoreMs)
    if (now - at > 90 * 24 * 60 * minute) continue
    tested.add(r.scope)
    if (!r.fenced || !r.verified) failures.add('unverified recovery')
    if (r.scope === 'zone' && lost > 0) failures.add('zone commit loss')
    if (protectedLoss > 0) failures.add('protected group loss')
    if (ordinary > 5 * minute) failures.add('ordinary recovery point')
    if (restore > 240 * minute) failures.add('restore time')
  }

  const complete = minutes.length === required
  const missing = required - minutes.length
  const errors = total.commands - total.definitive5s
  const enoughTraffic = total.commands > 0 && total.committed > 0
  if (complete) {
    if (errors * 1000 > total.commands) failures.add('definitive response')
    if (total.under750ms * 100 < total.commands * 95) failures.add('p95 latency')
    if (total.both * 100 < total.committed * 99) failures.add('projection and witness')
  }
  const measured = complete && total.commands > 0
  const exhausted = measured ? errors >= Math.floor(total.commands / 1000) : null
  const status = failures.size ? 'failed' : !minutes.length ? 'unknown' :
    !complete || !fresh || !enoughTraffic || tested.size < 2 ? 'partial' : 'passed'
  return {
    profile,status,deployment,image,end:exportData.end,fresh,missingMinutes:missing,
    total,errors,failures:[...failures],recoveryScopes:[...tested].sort(),
    remainingErrors:measured ? Math.floor(total.commands / 1000) - errors : null,
    peakHourMisses:measured ? peakHourMisses : null,
    page:measured ? peakHourMisses * 10000 >= total.commands : null,
    freeze:status !== 'passed' || exhausted
  }
}

if (import.meta.main) {
  try {
    const path = Bun.argv[2]
    check(Bun.argv.length <= 3)
    const data = path ? readFileSync(path) : undefined
    const report = evaluateAvailability(data && JSON.parse(data.toString('utf8')))
    const source = data && 'sha256:' + new Bun.CryptoHasher('sha256').update(data).digest('hex')
    console.log(JSON.stringify({...report,source}))
    process.exitCode = report.status === 'passed' && !report.freeze ? 0 :
      report.status === 'failed' || report.status === 'passed' ? 1 : 2
  } catch {
    console.log(JSON.stringify({profile,status:'invalid',freeze:true}))
    process.exitCode = 3
  }
}
