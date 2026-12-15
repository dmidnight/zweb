import assert from 'node:assert/strict'
import {writeFileSync} from 'node:fs'
import {type Command, execute, hash, keypair, seed} from '../../packages/kernel/index.ts'
import {parseExport, verifyExport} from '../verifier/index.ts'

function run(args:string[]) {
  const usage = 'Usage: bun apps/simulator/index.ts [--out path]'
  if (args.length === 1 && args[0] === '--help') return console.log(usage)
  if (args.length && (args.length !== 2 || args[0] !== '--out' || !args[1])) throw Error(usage)

  const key = keypair()
  let book = seed(key, {realm:'simulator', name:'Northstar Works', now:'2026-12-14T12:00:00.000Z'})
  let step = 0
  function act(actorId:string, cmd:Command) {
    book = execute(book, key, {id:'step-' + ++step, actorId, cmd, head:book.head})
  }
  function denied(attempt:()=>void, reason:RegExp) {
    const before = hash(book)
    assert.throws(attempt, reason)
    assert.equal(hash(book), before)
  }
  const byId = (id:string) => book.state.cases.items.find(c => c.id === id)!
  const sign = (actorId:string, caseId:string, action:string, evidence:string) => act(actorId, {
    type:'case.act', caseId, revision:byId(caseId).revision, action, evidence, outcome:'accept'
  })
  console.log('Northstar Works  •  simulated actors, evidence and funds  •  ' + book.state.now)
  denied(() => sign('atlas', 'REL-104', 'authorize', 'Self approval'), /person role owner/)
  sign('ian', 'REL-104', 'authorize', 'Reviewed build and independent verdict for 9bd72e')
  assert.equal(byId('REL-104').effects.at(-1)!.status, 'queued')
  console.log('REL-104   Blocked agent authorization. Ian approved. Deployment queued.')

  const permit = () => byId('PER-231')
  const payment = permit().facts.pay.id
  sign('maya', 'PER-231', 'inspect', 'Drawing B inspected')
  act('ian', {type:'session.advance', hours:1})
  sign('june', 'PER-231', 'submit', 'Drawing C corrects the site boundary')
  assert.equal(permit().facts.inspect, undefined)
  assert.equal(permit().facts.pay.id, payment)
  denied(() => sign('sol', 'PER-231', 'decide', 'Approval using old inspection'), /Requires inspect/)
  sign('maya', 'PER-231', 'inspect', 'Corrected boundary verified against survey C')
  sign('sol', 'PER-231', 'decide', 'Approved drawing C after reinspection')
  assert.equal(permit().status, 'completed')
  console.log('PER-231   Correction preserved payment and invalidated inspection. Approved after reinspection.')

  const mission = () => book.state.work.missions.find(m => m.id === 'factory')!
  const task = (taskId:string) => mission().tasks.find(t => t.id === taskId)!
  const work = (actor:string, type:string, taskId:string, fields:Record<string,unknown>={}) => act(actor, {
    type:'work.' + type, missionId:'factory', taskId, fence:task(taskId).fence, ...fields
  })
  const reports = [
    ['sage','baseline','Ten releases had a median duration of 12 hours','Release log #10'],
    ['atlas','build','Commit 9bd72e, Bun 1.4, output ' + hash('candidate'),'Build log #11'],
    ['forge','validate','Clean rebuild matched ' + hash('candidate'),'Comparison #12'],
    ['sage','report','Duration fell to 8 hours. Reopened defects remained at zero.','Release log #11']
  ]
  for (const [actor,id] of reports.slice(0,2)) work(actor, 'claim', id)
  for (const [actor,id,body,evidence] of reports) {
    if (!task(id).lease) work(actor, 'claim', id)
    work(actor, 'submit', id, {leaseId:task(id).lease!.id, cost:100, body, evidence})
    work('maya', 'review', id, {digest:task(id).results.at(-1)!.digest, verdict:'accept', evidence:'Checked ' + evidence})
    assert.equal(task(id).status, 'accepted')
  }
  assert.equal(mission().reserved, 0)
  console.log('Factory   Sage, Atlas and Forge completed four tasks. Maya reviewed each result.')

  const funds = (actor:string, type:string, fields:Record<string,unknown>) => act(actor, {type:'resource.' + type, accountId:'treasury', ...fields})
  const order = () => book.state.resources.orders[0]
  funds('ledger', 'observe', {amount:2500000, sequence:1, evidence:'Statement #1'})
  funds('june', 'request', {recipient:'ada', maximum:12000, purpose:'Survey fees', evidence:'Quote #20'})
  const orderId = order().id
  funds('eli', 'approve', {orderId, digest:order().digest})
  funds('ian', 'dispatch', {orderId, digest:order().approval!.digest})
  funds('sol', 'receipt', {orderId, reference:'Invoice #20', amount:10000, kind:'final', evidence:'Receipt #20'})
  assert.equal(order().status, 'settled')
  const account = book.state.resources.accounts.find(a => a.id === 'treasury')!
  assert.deepEqual([account.consumed, account.held, account.available], [10000, 0, account.issued - 10000])
  console.log('Treasury  Reserved $120, settled $100 and released $20.')

  const data = JSON.stringify(book) + '\n'
  const result = verifyExport(parseExport(data), {fingerprint:hash(key.publicKey), head:book.head})
  assert.equal(result.integrity, 'verified')
  console.log('Verified  ' + result.count + ' realm-signed events, snapshot and seal')
  console.log('Signer    ' + result.fingerprint)
  console.log('Head      ' + result.head)
  if (args.length) {
    writeFileSync(args[1], data, {flag:'wx', mode:0o600})
    console.log('Export    ' + args[1])
  }
}

try {
  run(process.argv.slice(2))
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
}
