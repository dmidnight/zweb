// Bounded release-join/1 reference evaluator, separate from the process/1 oracle.
// Digest labels stand for immutable artifacts. Integers denote trusted clock ticks.
// Principals come from the fixture's authenticated envelope. This exercises the
// decision rules, not key verification, event storage or external dispatch.
import { isDeepStrictEqual } from 'node:util'

type Actor = {epoch:number, role:string, kind:string, scope:string, from:number, until:number, controller:string|null}
type Candidate = {version:number, digest:string, policy:string, author:string}
type Initial = {object:string, revision:number, candidate:Candidate, streams:Record<string,number|null>, assignments:Record<string,Actor>}
type Command = Omit<Candidate,'author'> & {action:string, principal:string, expected:number, outcome:string, epoch:number, validUntil?:number, support?:string[]}
type Scenario = {initialStreams?:Initial['streams'], assignmentChanges?:Record<string,Partial<Actor>>, steps:[number,string,Partial<Command>?][]}
type State = Initial & {heads:Record<string,{id:string,principal:string,outcome:string,validUntil:number}>,events:string[],approval:string[]|null}
export type Specification = {profile:string,initial:Initial,commands:Record<string,Command>,cases:(Scenario & {name:string,expect:string[],events:string[],currentApproval:string[]|null})[]}

const tests = ['test-a', 'test-b']
const actions:Record<string,[string,string,string[]]> = {
  'test-a': ['runner','system',['pass','fail']],
  'test-b': ['runner','system',['pass','fail']],
  review: ['reviewer','agent',['accept','return']],
  authorize: ['owner','person',['approve']]
}

function all(values:(boolean|null)[]) {
  if (values.includes(false)) return false
  return values.includes(null) ? null : true
}

function independent(a:string|null,b:string|null|undefined) {
  return a && b ? a !== b : null
}

function evaluate(state:State, command:Command, now:number) {
  const {candidate, streams, heads, assignments} = state
  const {action, principal, expected, version, digest, policy, outcome, epoch} = command
  if (!Object.hasOwn(actions,action)) return 'denied'
  const [role,kind,allowed] = actions[action]
  const signing = action === 'authorize'
  const target = signing ? state.object : action
  const revision = signing ? state.revision : streams[action]
  const actor = assignments[principal]
  if (!actor || !allowed.includes(outcome)) return 'denied'
  if (revision === null) return 'unknown'
  if (expected !== revision || epoch !== actor.epoch || version !== candidate.version ||
      digest !== candidate.digest || policy !== candidate.policy) return 'stale'

  const predicates = [
    actor.role === role, actor.kind === kind, actor.scope === state.object,
    actor.from <= now && now < actor.until,
    independent(actor.controller,assignments[candidate.author].controller)
  ]
  // Missing stream coverage is unknown. A covered, empty stream is known false.
  function satisfies(id:string, required:string) {
    if (streams[id] === null) return null
    const event = heads[id]
    return !!event && event.validUntil > now && event.outcome === required
  }

  let support
  if (signing) {
    const results = tests.map(id => satisfies(id,'pass'))
    const selected = tests[results.indexOf(true)]
    predicates.push(selected ? true : results.includes(null) ? null : false)
    predicates.push(satisfies('review','accept'))
    predicates.push(independent(actor.controller,assignments[heads.review?.principal]?.controller))
    if (selected && heads.review) support = [heads[selected].id,heads.review.id]
  } else {
    predicates.push(Number.isSafeInteger(command.validUntil) && command.validUntil !== undefined && now < command.validUntil)
  }

  const verdict = all(predicates)
  if (verdict === false) return 'denied'
  if (verdict === null) return 'unknown'
  if (signing && !isDeepStrictEqual(command.support,support)) return 'stale'

  const id = target + ':' + (revision+1)
  state.events.push(id)
  if (signing) {
    state.revision++
    state.approval = support ?? null
  } else {
    streams[target] = revision+1
    heads[target] = {id, principal, outcome, validUntil:command.validUntil!}
  }
  return 'accepted'
}

export function replay(initial:Initial, commands:Record<string,Command>, scenario:Scenario) {
  const state:State = {...structuredClone(initial), heads:{}, events:[], approval:null}
  Object.assign(state.streams,scenario.initialStreams)
  for (const [id,patch] of Object.entries(scenario.assignmentChanges ?? {}))
    Object.assign(state.assignments[id],patch)

  let previous = -1
  const verdicts = scenario.steps.map(([now,commandId,changes]) => {
    if (!Number.isSafeInteger(now) || now < previous || !Object.hasOwn(commands,commandId))
      throw new Error('Invalid execution trace')
    previous = now
    const result = evaluate(state,{...commands[commandId], ...changes},now)
    // A committed authorization follows its exact original support, even if a
    // newly evaluated any-of would now choose another branch.
    const live = Object.values(state.heads).filter(event => now < event.validUntil)
    if (state.approval?.some(id => !live.some(event => event.id === id)))
      state.approval = null
    return result
  })
  return {verdicts, events:state.events, currentApproval:state.approval}
}
